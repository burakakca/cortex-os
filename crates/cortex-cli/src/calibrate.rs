//! `cortex calibrate`: 12 scenario-based engineering dilemmas sourced from the single canonical
//! `cortex_core::exocortex::CALIBRATION_DILEMMAS` table (`AC-03.1`), supporting:
//! - `--personal`: developer-local `$CORTEX_HOME/profile.yaml` (`0600` file / `0700` dir,
//!   `O_NOFOLLOW`, strict `PersonalProfile` schema without `guardian_watch`/`axioms`/`project_id`),
//! - Team guard on default / `--project` mode refusing to clobber `_genesis/constitution.yaml`
//!   when `_genesis/maintainers.toml` or `policy.lock.json` is present unless `--project --force`,
//! - Preservation of existing `project_id`, `axioms`, and `guardian_watch` when updating an existing
//!   workspace `_genesis/constitution.yaml`.

#![forbid(unsafe_code)]

pub use cortex_core::exocortex::{CALIBRATION_DILEMMAS, CalibrationDilemma};

use cortex_core::exocortex::calibrate_constitution_from_answers;
use cortex_core::rule_packs::verify_no_symlink_chain;
use cortex_core::{
    MAX_PERSONAL_PROFILE_BYTES, POLICY_LOCK_FILENAME, PersonalExpertiseOverlay, PersonalProfile,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const MAX_CONSTITUTION_BYTES: usize = cortex_core::MAX_CONSTITUTION_BYTES;
pub const DILEMMA_COUNT: usize = CALIBRATION_DILEMMAS.len();

/// Backward-compatible alias referencing the single canonical `cortex_core` dilemma table.
pub const TWELVE_DILEMMAS: &[CalibrationDilemma; DILEMMA_COUNT] = &CALIBRATION_DILEMMAS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DilemmaChoice {
    A,
    B,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CalibrateOptions {
    pub personal: bool,
    pub project: bool,
    pub force: bool,
    pub reset_axioms: bool,
    pub cortex_home: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalibrateOutcome {
    pub written_path: PathBuf,
    pub is_personal: bool,
    pub primary_language: String,
    pub axioms_count: usize,
    pub preserved_existing_axioms: bool,
    pub preserved_existing_guardians: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConstitutionDoc {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scip_sensitivity: Option<cortex_core::Sensitivity>,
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
    #[serde(default)]
    pub mastery: Vec<MasteryEntry>,
    #[serde(default)]
    pub active_growth: Vec<GrowthEntry>,
    #[serde(default)]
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

fn choices_to_u8_array(choices: &[DilemmaChoice; DILEMMA_COUNT]) -> [u8; DILEMMA_COUNT] {
    let mut raw = [0u8; DILEMMA_COUNT];
    for (idx, ch) in choices.iter().enumerate() {
        raw[idx] = match ch {
            DilemmaChoice::A => 0,
            DilemmaChoice::B => 1,
        };
    }
    raw
}

fn constitution_doc_from_core(core: &cortex_core::Constitution) -> ConstitutionDoc {
    ConstitutionDoc {
        version: core.version.clone(),
        project_id: core.project_id.clone(),
        scip_sensitivity: core.scip_sensitivity,
        identity: ConstitutionIdentity {
            profile: core.identity.profile.clone(),
            primary_language: core.identity.primary_language.clone(),
            preserve_english_terms: core.identity.preserve_english_terms,
        },
        expertise_map: ConstitutionExpertiseMap {
            mastery: core
                .expertise_map
                .mastery
                .iter()
                .map(|m| MasteryEntry {
                    domain: m.domain.clone(),
                    level: m.level.clone(),
                })
                .collect(),
            active_growth: core
                .expertise_map
                .active_growth
                .iter()
                .map(|g| GrowthEntry {
                    domain: g.domain.clone(),
                    target_level: g.target_level.clone(),
                })
                .collect(),
            guardian_watch: core
                .expertise_map
                .guardian_watch
                .iter()
                .map(|g| GuardianEntry {
                    domain: g.domain.clone(),
                    sensitivity: g.sensitivity.clone(),
                })
                .collect(),
        },
        axioms: core
            .axioms
            .iter()
            .map(|a| ConstitutionAxiom {
                id: a.id.clone(),
                statement: a.statement.clone(),
                reversibility: a.reversibility.as_str().to_string(),
                weight: a.weight,
                review_horizon_days: a.review_horizon_days,
            })
            .collect(),
    }
}

fn preserve_existing_team_fields(
    existing: &cortex_core::Constitution,
    mut calibrated: cortex_core::Constitution,
    reset_axioms: bool,
) -> (cortex_core::Constitution, bool, bool) {
    if let Some(pid) = existing
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        calibrated.project_id = Some(pid.to_string());
    }
    if calibrated.scip_sensitivity.is_none() && existing.scip_sensitivity.is_some() {
        calibrated.scip_sensitivity = existing.scip_sensitivity;
    }
    let mut preserved_axioms = false;
    let mut preserved_guardians = false;
    if !reset_axioms {
        if !existing.axioms.is_empty() {
            calibrated.axioms = existing.axioms.clone();
            preserved_axioms = true;
        }
        if !existing.expertise_map.guardian_watch.is_empty() {
            calibrated.expertise_map.guardian_watch =
                existing.expertise_map.guardian_watch.clone();
            preserved_guardians = true;
        }
    }
    (calibrated, preserved_axioms, preserved_guardians)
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
    [DilemmaChoice::A; DILEMMA_COUNT]
}

/// Run interactive 12-dilemma prompt over `reader` / `writer` using the canonical
/// `cortex_core::exocortex::CALIBRATION_DILEMMAS` table.
pub fn prompt_interactive_dilemmas<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
) -> io::Result<[DilemmaChoice; DILEMMA_COUNT]> {
    writeln!(
        writer,
        "CORTEX-OS v3.3 Cognitive Genesis Calibration (12 Engineering Dilemmas)"
    )?;
    let mut choices = default_dilemma_choices();

    for (idx, dilemma) in CALIBRATION_DILEMMAS.iter().enumerate() {
        writeln!(
            writer,
            "\n[{}/{}] {} ({})",
            idx + 1,
            DILEMMA_COUNT,
            dilemma.code,
            dilemma.category
        )?;
        writeln!(writer, "  {}", dilemma.prompt)?;
        writeln!(writer, "  [A] {}", dilemma.option_a)?;
        writeln!(writer, "  [B] {}", dilemma.option_b)?;
        write!(writer, "Select [A/B] (default A): ")?;
        writer.flush()?;

        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line.trim().is_empty() {
            choices[idx] = DilemmaChoice::A;
        } else {
            choices[idx] = parse_single_choice(&line)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        }
    }
    Ok(choices)
}

/// Synthesize a [`ConstitutionDoc`] from the 12 dilemma answers via `cortex_core` SSOT.
/// With [`default_dilemma_choices()`], produces the canonical `v3.3` `_genesis/constitution.yaml`.
pub fn build_constitution_from_choices(
    choices: &[DilemmaChoice; DILEMMA_COUNT],
) -> ConstitutionDoc {
    let raw = choices_to_u8_array(choices);
    let core = calibrate_constitution_from_answers(&raw, None, None);
    constitution_doc_from_core(&core)
}

/// Synthesize a developer-local [`PersonalProfile`] (`version`, `identity`,
/// `expertise_map.{mastery, active_growth}` ONLY — zero `guardian_watch`, `axioms`, or `project_id`).
pub fn build_personal_profile_from_choices(
    choices: &[DilemmaChoice; DILEMMA_COUNT],
) -> PersonalProfile {
    let raw = choices_to_u8_array(choices);
    let core = calibrate_constitution_from_answers(&raw, None, None);
    PersonalProfile {
        version: core.version,
        identity: Some(core.identity),
        expertise_map: Some(PersonalExpertiseOverlay {
            mastery: core.expertise_map.mastery,
            active_growth: core.expertise_map.active_growth,
        }),
    }
}

fn yaml_quote_scalar(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn render_personal_profile_yaml(profile: &PersonalProfile) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("# $CORTEX_HOME/profile.yaml (personal ZPD & language overlay; non-normative)\n");
    out.push_str(&format!("version: {}\n", yaml_quote_scalar(&profile.version)));
    if let Some(ref id) = profile.identity {
        out.push_str("identity:\n");
        out.push_str(&format!("  profile: {}\n", yaml_quote_scalar(&id.profile)));
        out.push_str(&format!(
            "  primary_language: {}\n",
            yaml_quote_scalar(&id.primary_language)
        ));
        out.push_str(&format!(
            "  preserve_english_terms: {}\n",
            id.preserve_english_terms
        ));
    }
    if let Some(ref exp) = profile.expertise_map {
        out.push_str("expertise_map:\n");
        if exp.mastery.is_empty() {
            out.push_str("  mastery: []\n");
        } else {
            out.push_str("  mastery:\n");
            for m in &exp.mastery {
                out.push_str(&format!("    - domain: {}\n", yaml_quote_scalar(&m.domain)));
                out.push_str(&format!("      level: {}\n", yaml_quote_scalar(&m.level)));
            }
        }
        if exp.active_growth.is_empty() {
            out.push_str("  active_growth: []\n");
        } else {
            out.push_str("  active_growth:\n");
            for ag in &exp.active_growth {
                out.push_str(&format!(
                    "    - domain: {}\n",
                    yaml_quote_scalar(&ag.domain)
                ));
                out.push_str(&format!(
                    "      target_level: {}\n",
                    yaml_quote_scalar(&ag.target_level)
                ));
            }
        }
    }
    out
}

fn resolve_personal_cortex_home(opts: &CalibrateOptions) -> io::Result<PathBuf> {
    if let Some(ref explicit) = opts.cortex_home {
        return Ok(explicit.clone());
    }
    if let Some(ch) = std::env::var_os("CORTEX_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(ch));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        return Ok(PathBuf::from(home).join(".cortex"));
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "cannot resolve personal profile directory: neither --cortex-home, $CORTEX_HOME, nor $HOME is set",
    ))
}

fn detect_team_governance_markers(workspace_root: &Path) -> io::Result<Vec<&'static str>> {
    let mut markers = Vec::new();
    let genesis_dir = workspace_root.join("_genesis");
    match fs::symlink_metadata(&genesis_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "_genesis must be a real directory (not a symlink)",
            ));
        }
        Ok(_) => {
            let maintainers_path = genesis_dir.join("maintainers.toml");
            match fs::symlink_metadata(&maintainers_path) {
                Ok(_) => markers.push("_genesis/maintainers.toml"),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let lock_path = workspace_root.join(POLICY_LOCK_FILENAME);
    match fs::symlink_metadata(&lock_path) {
        Ok(_) => markers.push(POLICY_LOCK_FILENAME),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(markers)
}

/// Atomically write `<cortex_home>/profile.yaml` (`0700` dir, `0600` file, `O_NOFOLLOW`,
/// strict [`PersonalProfile`] schema without `guardian_watch`, `axioms`, or `project_id`).
pub fn write_personal_profile_yaml(
    cortex_home: &Path,
    profile: &PersonalProfile,
) -> io::Result<PathBuf> {
    if let Err(msg) =
        crate::ipc::peer_process::ensure_human_non_subagent_process("write_personal_profile_yaml")
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
    }

    let content = render_personal_profile_yaml(profile);
    if content.len() > MAX_PERSONAL_PROFILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "generated personal profile.yaml exceeds {MAX_PERSONAL_PROFILE_BYTES} bytes limit"
            ),
        ));
    }

    // Verify strict `deny_unknown_fields` round-trip through `PersonalProfile::from_yaml_str`.
    PersonalProfile::from_yaml_str(&content).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("personal profile.yaml round-trip failed: {e}"),
        )
    })?;

    let out_path = cortex_home.join("profile.yaml");
    verify_no_symlink_chain(&out_path)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;

    match fs::symlink_metadata(cortex_home) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(cortex_home)?;
            fs::set_permissions(cortex_home, fs::Permissions::from_mode(0o700))?;
        }
        Err(e) => return Err(e),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "personal profile directory must be a real directory (not a symlink): {}",
                        cortex_home.display()
                    ),
                ));
            }
            fs::set_permissions(cortex_home, fs::Permissions::from_mode(0o700))?;
        }
    }

    if let Ok(meta) = fs::symlink_metadata(&out_path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} must not be a symlink", out_path.display()),
        ));
    }

    let nonce = crate::xml_envelope::generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    let tmp_path = cortex_home.join(format!(
        ".profile.yaml.tmp.{}.{}",
        std::process::id(),
        &nonce[..12]
    ));
    {
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp_path, &out_path)?;
    Ok(out_path)
}

/// Write `_genesis/constitution.yaml` safely (`O_NOFOLLOW`, `< 50 KB` cap, verified against both
/// `serde_yaml` and `cortex_core::Constitution::from_yaml_str`).
///
/// When `_genesis/constitution.yaml` already exists in `workspace_root`, existing `project_id` and
/// `scip_sensitivity` are always preserved. Existing `axioms` and `guardian_watch` entries are
/// preserved unless `reset_axioms` is explicitly enabled.
///
/// Returns `(written_path, preserved_existing_axioms, preserved_existing_guardians)`.
pub fn write_constitution_yaml_with_options(
    workspace_root: &Path,
    doc: &ConstitutionDoc,
    reset_axioms: bool,
) -> io::Result<(PathBuf, bool, bool)> {
    if let Err(msg) =
        crate::ipc::peer_process::ensure_human_non_subagent_process("write_constitution_yaml")
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
    }
    let json_val = serde_json::to_value(doc)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let calibrated_core: cortex_core::Constitution = serde_json::from_value(json_val)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

    let (existing_core, existed_on_disk) =
        cortex_core::Constitution::load_from_workspace(workspace_root)?;
    let (core_const, preserved_axioms, preserved_guardians) = if existed_on_disk {
        preserve_existing_team_fields(&existing_core, calibrated_core, reset_axioms)
    } else {
        (calibrated_core, false, false)
    };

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
    if let Ok(meta) = fs::symlink_metadata(&out_path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "_genesis/constitution.yaml must not be a symlink",
        ));
    }

    let nonce = crate::xml_envelope::generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    let tmp_path = genesis_dir.join(format!(
        ".constitution.yaml.tmp.{}.{}",
        std::process::id(),
        &nonce[..12]
    ));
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
    Ok((out_path, preserved_axioms, preserved_guardians))
}

/// Backward-compatible wrapper around [`write_constitution_yaml_with_options`] with
/// `reset_axioms = false`.
pub fn write_constitution_yaml(
    workspace_root: &Path,
    doc: &ConstitutionDoc,
) -> io::Result<PathBuf> {
    let (out_path, _, _) = write_constitution_yaml_with_options(workspace_root, doc, false)?;
    Ok(out_path)
}

/// Execute calibration using [`CalibrateOptions`] (`--personal`, `--project`, `--force`, optional
/// `cortex_home` override).
pub fn run_calibrate_with_options(
    workspace_root: &Path,
    choices: &[DilemmaChoice; DILEMMA_COUNT],
    opts: &CalibrateOptions,
) -> io::Result<CalibrateOutcome> {
    if let Err(msg) =
        crate::ipc::peer_process::ensure_human_non_subagent_process("cortex calibrate")
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
    }
    if opts.personal && opts.project {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot combine `--personal` and `--project`; choose either `--personal` (writes $CORTEX_HOME/profile.yaml) or `--project` (writes _genesis/constitution.yaml)",
        ));
    }
    if opts.personal && opts.reset_axioms {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot combine `--personal` and `--reset-axioms`; `--personal` writes `$CORTEX_HOME/profile.yaml` which never contains `axioms` or `guardian_watch`",
        ));
    }

    if opts.personal {
        let cortex_home = resolve_personal_cortex_home(opts)?;
        let profile = build_personal_profile_from_choices(choices);
        let primary_language = profile
            .identity
            .as_ref()
            .map(|id| id.primary_language.clone())
            .unwrap_or_else(|| "en".to_string());
        let written_path = write_personal_profile_yaml(&cortex_home, &profile)?;
        return Ok(CalibrateOutcome {
            written_path,
            is_personal: true,
            primary_language,
            axioms_count: 0,
            preserved_existing_axioms: false,
            preserved_existing_guardians: false,
        });
    }

    let team_markers = detect_team_governance_markers(workspace_root)?;
    if !team_markers.is_empty() && !(opts.project && opts.force) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to overwrite team `_genesis/constitution.yaml` because {} exist(s) in this workspace; run `cortex calibrate --personal` to write your personal `$CORTEX_HOME/profile.yaml` overlay, or (for team maintainers) run `cortex calibrate --project --force` to update the shared repository constitution",
                team_markers.join(" and ")
            ),
        ));
    }

    // Fail closed BEFORE writing `_genesis/constitution.yaml` if `.cortex/managed.lock.json`
    // is tampered or targets a newer Cortex version (`ADR-0018` §1).
    crate::upgrade::manifest::ensure_manifest_allows_write_for_current_cli(workspace_root)?;
    let doc = build_constitution_from_choices(choices);
    let (written_path, preserved_existing_axioms, preserved_existing_guardians) =
        write_constitution_yaml_with_options(workspace_root, &doc, opts.reset_axioms)?;
    crate::upgrade::manifest::record_generated_managed_files_nofollow(
        workspace_root,
        std::slice::from_ref(&written_path),
    )?;
    let (loaded, _) = cortex_core::Constitution::load_from_workspace(workspace_root)?;
    Ok(CalibrateOutcome {
        written_path,
        is_personal: false,
        primary_language: loaded.identity.primary_language,
        axioms_count: loaded.axioms.len(),
        preserved_existing_axioms,
        preserved_existing_guardians,
    })
}

/// Backward-compatible calibration entry point delegating to [`run_calibrate_with_options`] with
/// [`CalibrateOptions::default()`].
pub fn run_calibrate(
    workspace_root: &Path,
    choices: &[DilemmaChoice; DILEMMA_COUNT],
) -> io::Result<CalibrateOutcome> {
    run_calibrate_with_options(workspace_root, choices, &CalibrateOptions::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};

    #[test]
    fn twelve_dilemmas_parse_and_generate_canonical_constitution_under_50kb() {
        assert_eq!(CALIBRATION_DILEMMAS.len(), 12);
        assert_eq!(TWELVE_DILEMMAS.len(), 12);
        assert_eq!(CALIBRATION_DILEMMAS[8].code, "DIL-09");
        let parsed = parse_dilemma_answers("A,A,A,A,A,A,A,A,A,A,A,A").expect("parse comma list");
        assert_eq!(parsed, default_dilemma_choices());

        let compact = parse_dilemma_answers("BABAABAAABAB").expect("parse compact string");
        assert_eq!(compact[0], DilemmaChoice::B);
        assert_eq!(compact[11], DilemmaChoice::B);

        let doc = build_constitution_from_choices(&parsed);
        assert_eq!(doc.version, "3.3");
        assert_eq!(doc.identity.primary_language, "en");
        assert!(doc.identity.preserve_english_terms);
        assert_eq!(doc.expertise_map.mastery.len(), 2);
        assert_eq!(doc.expertise_map.active_growth.len(), 1);
        assert_eq!(doc.expertise_map.guardian_watch.len(), 2);
        assert_eq!(doc.axioms.len(), 3);
        assert_eq!(doc.axioms[0].id, "AX-001");
        assert_eq!(doc.axioms[0].reversibility, "one_way_door");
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

    #[test]
    fn dil09_dil10_and_dil11_apply_real_effects_without_dead_arms() {
        let base = default_dilemma_choices();
        let base_doc = build_constitution_from_choices(&base);

        // DIL-09: A = "en", B = "tr"
        let mut tr_choices = base;
        tr_choices[8] = DilemmaChoice::B;
        let tr_doc = build_constitution_from_choices(&tr_choices);
        assert_eq!(base_doc.identity.primary_language, "en");
        assert_eq!(tr_doc.identity.primary_language, "tr");

        // DIL-10: real effect even when DIL-01 is B
        let mut d10_a = base;
        d10_a[0] = DilemmaChoice::B;
        let mut d10_b = d10_a;
        d10_b[9] = DilemmaChoice::B;
        let doc_d10_a = build_constitution_from_choices(&d10_a);
        let doc_d10_b = build_constitution_from_choices(&d10_b);
        assert_eq!(doc_d10_a.axioms[0].reversibility, "one_way_door");
        assert_eq!(doc_d10_b.axioms[0].reversibility, "two_way_door");
        assert!(doc_d10_b.axioms[0].weight < doc_d10_a.axioms[0].weight);

        // DIL-11: real effect even when DIL-02 is B
        let mut d11_a = base;
        d11_a[1] = DilemmaChoice::B;
        let mut d11_b = d11_a;
        d11_b[10] = DilemmaChoice::B;
        let doc_d11_a = build_constitution_from_choices(&d11_a);
        let doc_d11_b = build_constitution_from_choices(&d11_b);
        assert_eq!(doc_d11_a.axioms[2].reversibility, "one_way_door");
        assert_eq!(doc_d11_b.axioms[2].reversibility, "two_way_door");
        assert!(doc_d11_b.axioms[1].weight < doc_d11_a.axioms[1].weight);
        assert_eq!(
            doc_d11_b.expertise_map.guardian_watch.len(),
            doc_d11_a.expertise_map.guardian_watch.len() + 1
        );
    }

    #[test]
    fn personal_mode_writes_0600_profile_without_normative_fields_and_rejects_symlinks() {
        let base = std::env::temp_dir().join(format!("cx-cal-personal-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("team_repo");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::write(ws.join("_genesis/maintainers.toml"), "version = \"1\"\n").unwrap();
        fs::write(ws.join(POLICY_LOCK_FILENAME), "{}").unwrap();

        let home_dir = base.join("cortex_home");
        let mut choices = default_dilemma_choices();
        choices[8] = DilemmaChoice::B; // Turkish personal language
        choices[3] = DilemmaChoice::B; // Frontend in active_growth

        let outcome = run_calibrate_with_options(
            &ws,
            &choices,
            &CalibrateOptions {
                personal: true,
                project: false,
                force: false,
                reset_axioms: false,
                cortex_home: Some(home_dir.clone()),
            },
        )
        .expect("--personal must succeed even in team-governed workspace");
        assert!(outcome.is_personal);
        assert_eq!(outcome.primary_language, "tr");
        assert_eq!(outcome.axioms_count, 0);
        assert_eq!(outcome.written_path, home_dir.join("profile.yaml"));
        assert!(!ws.join("_genesis/constitution.yaml").exists());

        // Verify 0700 dir and 0600 file permissions
        let dir_mode = fs::symlink_metadata(&home_dir).unwrap().mode() & 0o777;
        let file_mode = fs::symlink_metadata(&outcome.written_path).unwrap().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        // Verify strict PersonalProfile schema (zero guardian_watch/axioms/project_id)
        let raw = fs::read_to_string(&outcome.written_path).unwrap();
        assert!(!raw.contains("guardian_watch"));
        assert!(!raw.contains("axioms"));
        assert!(!raw.contains("project_id"));
        let loaded = PersonalProfile::load_for_cortex_home_nofollow(&home_dir)
            .expect("load personal profile")
            .expect("profile present");
        assert_eq!(loaded.identity.as_ref().unwrap().primary_language, "tr");
        assert_eq!(loaded.expertise_map.as_ref().unwrap().mastery.len(), 1);
        assert_eq!(loaded.expertise_map.as_ref().unwrap().active_growth.len(), 2);

        // Symlinked profile.yaml or cortex_home must be rejected
        let evil_target = base.join("outside.yaml");
        fs::write(&evil_target, "x").unwrap();
        let sym_home = base.join("sym_home");
        symlink(&home_dir, &sym_home).unwrap();
        let sym_err = run_calibrate_with_options(
            &ws,
            &choices,
            &CalibrateOptions {
                personal: true,
                project: false,
                force: false,
                reset_axioms: false,
                cortex_home: Some(sym_home),
            },
        )
        .expect_err("symlinked cortex_home must fail closed");
        assert_eq!(sym_err.kind(), io::ErrorKind::PermissionDenied);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn team_guard_blocks_default_and_project_without_force_and_preserves_team_fields_with_force() {
        let base = std::env::temp_dir().join(format!("cx-cal-teamguard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("repo");
        fs::create_dir_all(ws.join("_genesis")).unwrap();

        // Seed an existing team constitution with custom project_id, AX-004, and PCI-DSS red line.
        let existing_yaml = r#"version: "3.3"
project_id: "acme-payments-core"
identity:
  profile: "Team Baseline"
  primary_language: "en"
  preserve_english_terms: true
expertise_map:
  mastery:
    - domain: "Legacy Monolith"
      level: "SENIOR"
  active_growth:
    - domain: "Rust Systems"
      target_level: "ARCHITECT"
  guardian_watch:
    - domain: "PCI-DSS Cardholder Data Environment"
      sensitivity: "STRICT"
axioms:
  - id: "AX-001"
    statement: "Custom team payment ledger invariant."
    reversibility: "one_way_door"
    weight: 0.99
    review_horizon_days: 365
  - id: "AX-004"
    statement: "All payout webhooks must verify HMAC-SHA256."
    reversibility: "one_way_door"
    weight: 0.97
    review_horizon_days: 180
"#;
        fs::write(ws.join("_genesis/constitution.yaml"), existing_yaml).unwrap();
        fs::write(ws.join("_genesis/maintainers.toml"), "version = \"1\"\n").unwrap();

        let mut choices = default_dilemma_choices();
        choices[8] = DilemmaChoice::B; // Turkish

        // 1. Default mode refused with actionable error
        let err_default = run_calibrate(&ws, &choices)
            .expect_err("default calibrate must refuse team repo with maintainers.toml");
        assert_eq!(err_default.kind(), io::ErrorKind::PermissionDenied);
        assert!(err_default.to_string().contains("cortex calibrate --personal"));
        assert!(err_default.to_string().contains("cortex calibrate --project --force"));

        // 2. `--project` without `--force` also refused
        let err_proj = run_calibrate_with_options(
            &ws,
            &choices,
            &CalibrateOptions {
                personal: false,
                project: true,
                force: false,
                reset_axioms: false,
                cortex_home: None,
            },
        )
        .expect_err("--project without --force must refuse team repo");
        assert_eq!(err_proj.kind(), io::ErrorKind::PermissionDenied);

        // 3. Also test `policy.lock.json` alone triggers guard
        fs::remove_file(ws.join("_genesis/maintainers.toml")).unwrap();
        fs::write(ws.join(POLICY_LOCK_FILENAME), "{}").unwrap();
        let err_lock = run_calibrate(&ws, &choices)
            .expect_err("policy.lock.json alone must trigger team guard");
        assert_eq!(err_lock.kind(), io::ErrorKind::PermissionDenied);
        assert!(err_lock.to_string().contains(POLICY_LOCK_FILENAME));

        // 4. `--project --force` succeeds AND preserves project_id, axioms, and guardian_watch!
        let ok = run_calibrate_with_options(
            &ws,
            &choices,
            &CalibrateOptions {
                personal: false,
                project: true,
                force: true,
                reset_axioms: false,
                cortex_home: None,
            },
        )
        .expect("--project --force must succeed");
        assert!(!ok.is_personal);
        assert_eq!(ok.primary_language, "tr");
        assert_eq!(ok.axioms_count, 2);

        let (reloaded, existed) = cortex_core::Constitution::load_from_workspace(&ws).unwrap();
        assert!(existed);
        assert_eq!(reloaded.project_id.as_deref(), Some("acme-payments-core"));
        assert_eq!(reloaded.identity.primary_language, "tr");
        assert_eq!(reloaded.axioms.len(), 2);
        assert_eq!(reloaded.axioms[0].statement, "Custom team payment ledger invariant.");
        assert_eq!(reloaded.axioms[1].id, "AX-004");
        assert_eq!(reloaded.expertise_map.guardian_watch.len(), 1);
        assert_eq!(
            reloaded.expertise_map.guardian_watch[0].domain,
            "PCI-DSS Cardholder Data Environment"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn m8_calibrate_writes_managed_lock_manifest_and_passes_doc10() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-m8-cal-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let personal_ws = base.join("personal_ws");
        let ch = base.join("ch");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&personal_ws).unwrap();
        fs::create_dir_all(&ch).unwrap();

        // 1. Workspace calibration writes `_genesis/constitution.yaml` AND `.cortex/managed.lock.json`.
        let outcome = run_calibrate(&ws, &default_dilemma_choices()).expect("run_calibrate");
        assert!(!outcome.is_personal);
        let manifest = crate::upgrade::manifest::load_manifest_nofollow(&ws)
            .expect("load manifest")
            .expect("managed.lock.json written by calibrate");
        let entry = manifest
            .entries
            .get("_genesis/constitution.yaml")
            .expect("constitution entry recorded");
        assert_eq!(entry.mode, crate::upgrade::manifest::ManagedMode::KeyManagedConstitution);
        assert_eq!(entry.managed_version, crate::CORTEX_CLI_VERSION);

        let mut fail = None;
        let doc10 = crate::doctor::run_doc10_template_drift_check(&ws, None, &mut fail);
        assert!(fail.is_none());
        assert_eq!(doc10.check.status, "ok", "DOC-10 detail: {}", doc10.check.detail);
        assert!(doc10.check.detail.contains("drift=0"));

        // 2. `--personal` calibration writes `$CORTEX_HOME/profile.yaml` and NEVER touches workspace manifest.
        let p_out = run_calibrate_with_options(
            &personal_ws,
            &default_dilemma_choices(),
            &CalibrateOptions {
                personal: true,
                project: false,
                force: false,
                reset_axioms: false,
                cortex_home: Some(ch),
            },
        )
        .expect("personal calibrate");
        assert!(p_out.is_personal);
        assert!(
            !personal_ws
                .join(crate::upgrade::manifest::MANIFEST_REL_PATH)
                .exists()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn df314_15_scip_sensitivity_preserved_blake3_stable_and_reset_axioms_enforced() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-df314-15-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(ws.join("_genesis")).unwrap();

        // 1. `scip_sensitivity: None` keeps `Constitution::canonical_blake3()` byte-identical across
        //    `ConstitutionDoc` conversion, while `Some(Public|Shareable|LocalOnly)` round-trips cleanly.
        let base_core = cortex_core::Constitution::default_profile();
        assert_eq!(base_core.scip_sensitivity, None);
        let doc_none = constitution_doc_from_core(&base_core);
        assert_eq!(doc_none.scip_sensitivity, None);
        let core_roundtrip: cortex_core::Constitution =
            serde_json::from_value(serde_json::to_value(&doc_none).unwrap()).unwrap();
        assert_eq!(
            core_roundtrip.canonical_blake3(),
            base_core.canonical_blake3(),
            "scip_sensitivity: None must keep canonical_blake3 byte-identical"
        );
        for sens in [
            cortex_core::Sensitivity::Public,
            cortex_core::Sensitivity::Shareable,
            cortex_core::Sensitivity::LocalOnly,
        ] {
            let mut c = base_core.clone();
            c.scip_sensitivity = Some(sens);
            let yaml = c.to_yaml_string();
            let parsed_doc: ConstitutionDoc = serde_yaml::from_str(&yaml).expect("parse doc yaml");
            assert_eq!(parsed_doc.scip_sensitivity, Some(sens));
            let parsed_core = cortex_core::Constitution::from_yaml_str(&yaml).expect("parse core");
            assert_eq!(parsed_core.scip_sensitivity, Some(sens));
        }

        // 2. Seed existing workspace constitution with `project_id`, `scip_sensitivity: public`,
        //    custom `axioms`, and custom `guardian_watch`.
        let seeded_yaml = r#"version: "3.3"
project_id: "acme-core"
scip_sensitivity: "public"
identity:
  profile: "Baseline"
  primary_language: "en"
  preserve_english_terms: true
expertise_map:
  mastery:
    - domain: "Legacy"
      level: "SENIOR"
  active_growth:
    - domain: "Rust"
      target_level: "ARCHITECT"
  guardian_watch:
    - domain: "Custom HIPAA Boundary"
      sensitivity: "STRICT"
axioms:
  - id: "AX-CUSTOM-1"
    statement: "Custom single axiom kept unless reset."
    reversibility: "one_way_door"
    weight: 0.99
    review_horizon_days: 365
"#;
        fs::write(ws.join("_genesis/constitution.yaml"), seeded_yaml).unwrap();

        let mut choices = default_dilemma_choices();
        choices[8] = DilemmaChoice::B; // Turkish

        // 3. Default recalibration preserves `project_id`, `scip_sensitivity`, `axioms`, and `guardian_watch`.
        let kept = run_calibrate_with_options(
            &ws,
            &choices,
            &CalibrateOptions {
                personal: false,
                project: false,
                force: false,
                reset_axioms: false,
                cortex_home: None,
            },
        )
        .expect("default calibrate preserves existing team fields");
        assert!(kept.preserved_existing_axioms);
        assert!(kept.preserved_existing_guardians);
        assert_eq!(kept.axioms_count, 1);
        let (after_keep, existed) = cortex_core::Constitution::load_from_workspace(&ws).unwrap();
        assert!(existed);
        assert_eq!(after_keep.project_id.as_deref(), Some("acme-core"));
        assert_eq!(after_keep.scip_sensitivity, Some(cortex_core::Sensitivity::Public));
        assert_eq!(after_keep.axioms.len(), 1);
        assert_eq!(after_keep.axioms[0].id, "AX-CUSTOM-1");
        assert_eq!(after_keep.expertise_map.guardian_watch[0].domain, "Custom HIPAA Boundary");

        // 4. `--reset-axioms` replaces `axioms` & `guardian_watch`, while STILL preserving `project_id` & `scip_sensitivity`!
        let reset = run_calibrate_with_options(
            &ws,
            &choices,
            &CalibrateOptions {
                personal: false,
                project: false,
                force: false,
                reset_axioms: true,
                cortex_home: None,
            },
        )
        .expect("--reset-axioms succeeds in non-team repo");
        assert!(!reset.preserved_existing_axioms);
        assert!(!reset.preserved_existing_guardians);
        assert_eq!(reset.axioms_count, 3);
        let (after_reset, _) = cortex_core::Constitution::load_from_workspace(&ws).unwrap();
        assert_eq!(after_reset.project_id.as_deref(), Some("acme-core"));
        assert_eq!(after_reset.scip_sensitivity, Some(cortex_core::Sensitivity::Public));
        assert_eq!(after_reset.axioms.len(), 3);
        assert_eq!(after_reset.axioms[0].id, "AX-001");
        assert_ne!(after_reset.expertise_map.guardian_watch[0].domain, "Custom HIPAA Boundary");

        // 5. `--personal --reset-axioms` is rejected with `InvalidInput`.
        let err_personal_reset = run_calibrate_with_options(
            &ws,
            &choices,
            &CalibrateOptions {
                personal: true,
                project: false,
                force: false,
                reset_axioms: true,
                cortex_home: Some(base.join("ch")),
            },
        )
        .expect_err("--personal --reset-axioms must fail with InvalidInput");
        assert_eq!(err_personal_reset.kind(), io::ErrorKind::InvalidInput);

        // 6. Team repo (`maintainers.toml`) blocks `--reset-axioms` without `--project --force` (`PermissionDenied`),
        //    and allows it with `--project --force --reset-axioms` while still preserving `project_id` & `scip_sensitivity`.
        fs::write(ws.join("_genesis/constitution.yaml"), seeded_yaml).unwrap();
        fs::write(ws.join("_genesis/maintainers.toml"), "version = \"1\"\n").unwrap();
        let err_team_reset = run_calibrate_with_options(
            &ws,
            &choices,
            &CalibrateOptions {
                personal: false,
                project: false,
                force: false,
                reset_axioms: true,
                cortex_home: None,
            },
        )
        .expect_err("team repo must block --reset-axioms without --project --force");
        assert_eq!(err_team_reset.kind(), io::ErrorKind::PermissionDenied);

        let team_reset_ok = run_calibrate_with_options(
            &ws,
            &choices,
            &CalibrateOptions {
                personal: false,
                project: true,
                force: true,
                reset_axioms: true,
                cortex_home: None,
            },
        )
        .expect("team repo allows --project --force --reset-axioms");
        assert!(!team_reset_ok.preserved_existing_axioms);
        assert!(!team_reset_ok.preserved_existing_guardians);
        let (team_after, _) = cortex_core::Constitution::load_from_workspace(&ws).unwrap();
        assert_eq!(team_after.project_id.as_deref(), Some("acme-core"));
        assert_eq!(team_after.scip_sensitivity, Some(cortex_core::Sensitivity::Public));
        assert_eq!(team_after.axioms.len(), 3);
        assert_eq!(team_after.axioms[0].id, "AX-001");

        let _ = fs::remove_dir_all(&base);
    }
}
