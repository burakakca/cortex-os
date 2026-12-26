//! Decoupled personal ZPD calibration (`cortex calibrate --personal`, `ADR-0024` §4):
//! dedicated 5-question interactive wizard, deterministic non-interactive partial-flag merge,
//! strict `domain[:LEVEL]` and BCP-47 language validation, and hardened `0700`/`0600`
//! `O_NOFOLLOW | O_NONBLOCK` + EUID atomic writer targeting strictly `$CORTEX_HOME/profile.yaml`.

#![forbid(unsafe_code)]

pub use crate::calibrate_personal_io::{
    render_personal_profile_yaml, resolve_personal_cortex_home_path, write_personal_profile_yaml,
    write_personal_profile_yaml_for_uid,
};

use crate::calibrate::CalibrateOutcome;
use cortex_core::exocortex::{ActiveGrowthEntry, IdentityProfile, MasteryEntry};
use cortex_core::{PersonalExpertiseOverlay, PersonalProfile};
use std::io::{self, BufRead, Write};
use std::path::Path;

pub const DEFAULT_PERSONAL_PROFILE_TITLE: &str = "Software Engineer";
pub const DEFAULT_PERSONAL_LANGUAGE: &str = "en";
pub const DEFAULT_MASTERY_LEVEL: &str = "SENIOR_PLUS";
pub const DEFAULT_GROWTH_LEVEL: &str = "ARCHITECT";

const MAX_PROFILE_TITLE_CHARS: usize = 200;
const MAX_LANGUAGE_TAG_CHARS: usize = 35;
const MAX_DOMAIN_CHARS: usize = 200;
const MAX_LEVEL_CHARS: usize = 64;
const MAX_ZPD_ENTRIES: usize = 64;

/// Deterministic non-interactive partial-update flags for `cortex calibrate --personal`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersonalCalibrateInput {
    pub profile: Option<String>,
    pub lang: Option<String>,
    pub no_preserve_english_terms: bool,
    pub mastery: Vec<String>,
    pub growth: Vec<String>,
}

impl PersonalCalibrateInput {
    pub fn has_any_flag(&self) -> bool {
        self.profile.is_some()
            || self.lang.is_some()
            || self.no_preserve_english_terms
            || !self.mastery.is_empty()
            || !self.growth.is_empty()
    }
}

fn default_neutral_identity() -> IdentityProfile {
    IdentityProfile {
        profile: DEFAULT_PERSONAL_PROFILE_TITLE.to_string(),
        primary_language: DEFAULT_PERSONAL_LANGUAGE.to_string(),
        preserve_english_terms: true,
    }
}

/// Neutral personal profile baseline used when no `$CORTEX_HOME/profile.yaml` exists yet.
pub fn default_neutral_personal_profile() -> PersonalProfile {
    PersonalProfile {
        version: "3.3".to_string(),
        identity: Some(default_neutral_identity()),
        expertise_map: Some(PersonalExpertiseOverlay::default()),
    }
}

fn unpack_base_profile(
    existing: Option<PersonalProfile>,
) -> (String, IdentityProfile, PersonalExpertiseOverlay) {
    let base = existing.unwrap_or_else(default_neutral_personal_profile);
    let version = if base.version.trim().is_empty() {
        "3.3".to_string()
    } else {
        base.version
    };
    let identity = base.identity.unwrap_or_else(default_neutral_identity);
    let expertise = base.expertise_map.unwrap_or_default();
    (version, identity, expertise)
}

fn reject_control_bytes(raw: &str, field: &str) -> Result<(), String> {
    if let Some(b) = raw.bytes().find(|&b| b < 0x20 || b == 0x7f) {
        return Err(format!(
            "invalid `{field}`: disallowed ASCII control byte 0x{b:02x}"
        ));
    }
    Ok(())
}

/// Validate a personal role/profile title (non-empty, zero control bytes, bounded length).
pub fn validate_profile_title(raw: &str) -> Result<String, String> {
    reject_control_bytes(raw, "profile")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("invalid `--profile`: value must not be empty".to_string());
    }
    if trimmed.chars().count() > MAX_PROFILE_TITLE_CHARS {
        return Err(format!(
            "invalid `--profile`: exceeds {MAX_PROFILE_TITLE_CHARS} characters"
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate a BCP-47 primary language tag (e.g. `en`, `tr`, `en-US`, `tr-TR`, `zh-Hans-CN`).
pub fn validate_language_tag(raw: &str) -> Result<String, String> {
    reject_control_bytes(raw, "lang")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_LANGUAGE_TAG_CHARS {
        return Err(format!(
            "invalid `--lang` `{trimmed}`: language tag must be 1..={MAX_LANGUAGE_TAG_CHARS} bytes"
        ));
    }
    let mut parts = trimmed.split('-');
    let primary = parts.next().unwrap_or_default();
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(format!(
            "invalid `--lang` `{trimmed}`: primary language subtag must be 2–3 ASCII letters (BCP-47, e.g. `en`, `tr`, `en-US`)"
        ));
    }
    for subtag in parts {
        if subtag.is_empty()
            || subtag.len() > 8
            || !subtag.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(format!(
                "invalid `--lang` `{trimmed}`: invalid BCP-47 subtag `{subtag}`"
            ));
        }
    }
    Ok(trimmed.to_string())
}

fn parse_domain_level_spec(
    raw: &str,
    default_level: &str,
    flag_label: &str,
) -> Result<(String, String), String> {
    reject_control_bytes(raw, flag_label)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("invalid `{flag_label}`: entry must not be empty"));
    }
    let (domain, level) = match trimmed.rsplit_once(':') {
        Some((dom_raw, lvl_raw)) => {
            let (raw_domain, raw_level) = (dom_raw.trim(), lvl_raw.trim());
            if raw_domain.is_empty() || raw_level.is_empty() {
                return Err(format!(
                    "invalid `{flag_label}` `{trimmed}`: both domain and level around `:` must be non-empty"
                ));
            }
            (raw_domain, raw_level)
        }
        None => (trimmed, default_level),
    };
    if domain.chars().count() > MAX_DOMAIN_CHARS || level.chars().count() > MAX_LEVEL_CHARS {
        return Err(format!(
            "invalid `{flag_label}`: domain (max {MAX_DOMAIN_CHARS}) or level (max {MAX_LEVEL_CHARS}) exceeds length cap"
        ));
    }
    Ok((domain.to_string(), level.to_string()))
}

/// Parse `<DOMAIN[:LEVEL]>` for `--mastery` using `rsplit_once(':')` (`SENIOR_PLUS` default).
pub fn parse_mastery_spec(raw: &str) -> Result<MasteryEntry, String> {
    let (domain, level) = parse_domain_level_spec(raw, DEFAULT_MASTERY_LEVEL, "--mastery")?;
    Ok(MasteryEntry { domain, level })
}

/// Parse `<DOMAIN[:TARGET_LEVEL]>` for `--growth` using `rsplit_once(':')` (`ARCHITECT` default).
pub fn parse_growth_spec(raw: &str) -> Result<ActiveGrowthEntry, String> {
    let (domain, target_level) = parse_domain_level_spec(raw, DEFAULT_GROWTH_LEVEL, "--growth")?;
    Ok(ActiveGrowthEntry {
        domain,
        target_level,
    })
}

fn parse_zpd_entries<T, F>(specs: &[String], flag_label: &str, parser: F) -> Result<Vec<T>, String>
where
    F: Fn(&str) -> Result<T, String>,
{
    if specs.len() > MAX_ZPD_ENTRIES {
        return Err(format!(
            "invalid `{flag_label}`: exceeds maximum of {MAX_ZPD_ENTRIES} entries"
        ));
    }
    specs.iter().map(|raw| parser(raw)).collect()
}

/// Deterministically merge supplied [`PersonalCalibrateInput`] flags onto an existing verified
/// [`PersonalProfile`] (or neutral defaults when absent), preserving all unmodified fields.
pub fn build_personal_profile_from_input(
    existing: Option<PersonalProfile>,
    input: &PersonalCalibrateInput,
) -> Result<PersonalProfile, String> {
    let (version, mut identity, mut expertise) = unpack_base_profile(existing);
    if let Some(ref raw_profile) = input.profile {
        identity.profile = validate_profile_title(raw_profile)?;
    }
    if let Some(ref raw_lang) = input.lang {
        identity.primary_language = validate_language_tag(raw_lang)?;
    }
    if input.no_preserve_english_terms {
        identity.preserve_english_terms = false;
    }
    if !input.mastery.is_empty() {
        expertise.mastery = parse_zpd_entries(&input.mastery, "--mastery", parse_mastery_spec)?;
    }
    if !input.growth.is_empty() {
        expertise.active_growth = parse_zpd_entries(&input.growth, "--growth", parse_growth_spec)?;
    }
    Ok(PersonalProfile {
        version,
        identity: Some(identity),
        expertise_map: Some(expertise),
    })
}

fn parse_yes_no_input(raw: &str, default_val: bool) -> Result<bool, String> {
    reject_control_bytes(raw, "preserve_english_terms")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default_val);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "y" | "yes" | "true" | "1" => Ok(true),
        "n" | "no" | "false" | "0" => Ok(false),
        other => Err(format!(
            "invalid yes/no response `{other}` (expected `y`/`yes` or `n`/`no`)"
        )),
    }
}

fn parse_comma_separated_specs(raw: &str) -> Result<Option<Vec<String>>, String> {
    reject_control_bytes(raw, "zpd_domains")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.eq_ignore_ascii_case("clear") || trimmed.eq_ignore_ascii_case("none") {
        return Ok(Some(Vec::new()));
    }
    let items: Vec<String> = trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if items.is_empty() {
        Ok(None)
    } else if items.len() > MAX_ZPD_ENTRIES {
        Err(format!(
            "exceeds maximum of {MAX_ZPD_ENTRIES} domain entries"
        ))
    } else {
        Ok(Some(items))
    }
}

fn prompt_line<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    prompt: &str,
) -> io::Result<String> {
    write!(writer, "{prompt}")?;
    writer.flush()?;
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "personal calibration aborted (EOF)",
        ));
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn invalid_input(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn prompt_zpd_domain_list<R: BufRead, W: Write, T, F>(
    reader: &mut R,
    writer: &mut W,
    prompt: &str,
    flag_label: &str,
    parser: F,
) -> io::Result<Option<Vec<T>>>
where
    F: Fn(&str) -> Result<T, String>,
{
    let raw = prompt_line(reader, writer, prompt)?;
    match parse_comma_separated_specs(&raw).map_err(invalid_input)? {
        Some(specs) => parse_zpd_entries(&specs, flag_label, parser)
            .map(Some)
            .map_err(invalid_input),
        None => Ok(None),
    }
}

/// Run the dedicated 5-question interactive personal ZPD calibration wizard (`ADR-0024` §4.1).
///
/// Covers strictly: (1) role/profile title, (2) primary language tag, (3) preserve English terms,
/// (4) mastery domains (`domain[:LEVEL]`), and (5) active growth domains (`domain[:TARGET_LEVEL]`).
pub fn prompt_interactive_personal_zpd<R: BufRead, W: Write>(
    existing: Option<&PersonalProfile>,
    mut reader: R,
    mut writer: W,
) -> io::Result<PersonalProfile> {
    let (version, mut identity, mut expertise) = unpack_base_profile(existing.cloned());
    writeln!(
        writer,
        "CORTEX-OS Personal ZPD Calibration (5 Questions -> $CORTEX_HOME/profile.yaml)"
    )?;

    let q1 = format!(
        "\n[1/5] Role / profile title [{}]: ",
        crate::tui::sanitize_terminal_text(&identity.profile)
    );
    let line1 = prompt_line(&mut reader, &mut writer, &q1)?;
    if !line1.trim().is_empty() {
        identity.profile = validate_profile_title(&line1).map_err(invalid_input)?;
    }

    let q2 = format!(
        "\n[2/5] Primary language tag (BCP-47, e.g. en, tr, en-US) [{}]: ",
        crate::tui::sanitize_terminal_text(&identity.primary_language)
    );
    let line2 = prompt_line(&mut reader, &mut writer, &q2)?;
    if !line2.trim().is_empty() {
        identity.primary_language = validate_language_tag(&line2).map_err(invalid_input)?;
    }

    let yn_hint = if identity.preserve_english_terms {
        "Y/n"
    } else {
        "y/N"
    };
    let q3 = format!("\n[3/5] Preserve English technical terms [{yn_hint}]: ");
    let line3 = prompt_line(&mut reader, &mut writer, &q3)?;
    identity.preserve_english_terms =
        parse_yes_no_input(&line3, identity.preserve_english_terms).map_err(invalid_input)?;

    let current_mastery = if expertise.mastery.is_empty() {
        "none".to_string()
    } else {
        expertise
            .mastery
            .iter()
            .map(|m| {
                format!(
                    "{}:{}",
                    crate::tui::sanitize_terminal_text(&m.domain),
                    crate::tui::sanitize_terminal_text(&m.level)
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let q4 = format!(
        "\n[4/5] Mastery domains (comma-separated domain[:LEVEL], default {DEFAULT_MASTERY_LEVEL}; blank keeps current, `clear` empties) [current: {current_mastery}]: "
    );
    if let Some(entries) = prompt_zpd_domain_list(
        &mut reader,
        &mut writer,
        &q4,
        "--mastery",
        parse_mastery_spec,
    )? {
        expertise.mastery = entries;
    }

    let current_growth = if expertise.active_growth.is_empty() {
        "none".to_string()
    } else {
        expertise
            .active_growth
            .iter()
            .map(|g| {
                format!(
                    "{}:{}",
                    crate::tui::sanitize_terminal_text(&g.domain),
                    crate::tui::sanitize_terminal_text(&g.target_level)
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let q5 = format!(
        "\n[5/5] Active growth domains (comma-separated domain[:TARGET_LEVEL], default {DEFAULT_GROWTH_LEVEL}; blank keeps current, `clear` empties) [current: {current_growth}]: "
    );
    if let Some(entries) =
        prompt_zpd_domain_list(&mut reader, &mut writer, &q5, "--growth", parse_growth_spec)?
    {
        expertise.active_growth = entries;
    }

    Ok(PersonalProfile {
        version,
        identity: Some(identity),
        expertise_map: Some(expertise),
    })
}

fn finish_personal_write(
    cortex_home: &Path,
    profile: &PersonalProfile,
) -> io::Result<CalibrateOutcome> {
    let written_path = write_personal_profile_yaml(cortex_home, profile)?;
    let primary_language = profile
        .identity
        .as_ref()
        .map(|id| id.primary_language.clone())
        .unwrap_or_else(|| DEFAULT_PERSONAL_LANGUAGE.to_string());
    Ok(CalibrateOutcome {
        written_path,
        is_personal: true,
        primary_language,
        axioms_count: 0,
        preserved_existing_axioms: false,
        preserved_existing_guardians: false,
    })
}

/// Validate supplied non-interactive personal ZPD flags strictly before `/dev/tty` PIN.
pub(crate) fn validate_personal_calibrate_input(
    input: &PersonalCalibrateInput,
) -> Result<(), String> {
    if !input.has_any_flag() {
        return Ok(());
    }
    build_personal_profile_from_input(None, input).map(|_| ())
}

/// Non-interactive personal calibration loading any verified existing `$CORTEX_HOME/profile.yaml`,
/// applying only supplied flags, and atomically writing back `0600`.
pub fn run_personal_calibrate_non_interactive(
    cortex_home: &Path,
    input: &PersonalCalibrateInput,
) -> io::Result<CalibrateOutcome> {
    let existing = PersonalProfile::load_for_cortex_home_nofollow(cortex_home)?;
    let profile = build_personal_profile_from_input(existing, input).map_err(invalid_input)?;
    finish_personal_write(cortex_home, &profile)
}

/// Interactive 5-question personal ZPD calibration writing strictly `$CORTEX_HOME/profile.yaml`.
pub fn run_personal_calibrate_interactive<R: BufRead, W: Write>(
    cortex_home: &Path,
    reader: R,
    writer: W,
) -> io::Result<CalibrateOutcome> {
    let existing = PersonalProfile::load_for_cortex_home_nofollow(cortex_home)?;
    let profile = prompt_interactive_personal_zpd(existing.as_ref(), reader, writer)?;
    finish_personal_write(cortex_home, &profile)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;

    #[test]
    fn domain_level_rsplit_and_language_tag_validation_fail_closed() {
        assert_eq!(
            parse_mastery_spec("Rust Systems").unwrap(),
            MasteryEntry {
                domain: "Rust Systems".to_string(),
                level: "SENIOR_PLUS".to_string()
            }
        );
        assert_eq!(
            parse_mastery_spec("C++: Templates:STAFF").unwrap(),
            MasteryEntry {
                domain: "C++: Templates".to_string(),
                level: "STAFF".to_string()
            }
        );
        assert_eq!(
            parse_growth_spec("Formal Verification").unwrap(),
            ActiveGrowthEntry {
                domain: "Formal Verification".to_string(),
                target_level: "ARCHITECT".to_string()
            }
        );
        assert_eq!(
            parse_growth_spec("eBPF Tracing:PRINCIPAL").unwrap(),
            ActiveGrowthEntry {
                domain: "eBPF Tracing".to_string(),
                target_level: "PRINCIPAL".to_string()
            }
        );

        for bad in ["", "  ", ":SENIOR", "Rust:", "Rust:\nSTAFF", "Rust\x00Sys"] {
            assert!(
                parse_mastery_spec(bad).is_err(),
                "expected error for `{bad}`"
            );
            assert!(
                parse_growth_spec(bad).is_err(),
                "expected error for `{bad}`"
            );
        }

        for good_lang in ["en", "tr", "en-US", "tr-TR", "zh-Hans-CN", "fil"] {
            assert_eq!(validate_language_tag(good_lang).unwrap(), good_lang);
        }
        for bad_lang in [
            "", "e", "english", "en_US", "en-", "-en", "en--US", "en US", "en\n",
        ] {
            assert!(
                validate_language_tag(bad_lang).is_err(),
                "expected language rejection for `{bad_lang}`"
            );
        }
    }

    #[test]
    fn partial_flag_merge_preserves_unmodified_fields_and_interactive_wizard_prompts_5_questions() {
        let base = std::env::temp_dir().join(format!("cx-cal-pers-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ch = base.join("cortex-home");

        let first = run_personal_calibrate_non_interactive(
            &ch,
            &PersonalCalibrateInput {
                profile: Some("Staff Systems Engineer".to_string()),
                lang: Some("en-US".to_string()),
                no_preserve_english_terms: false,
                mastery: vec![
                    "Rust Kernel:STAFF".to_string(),
                    "SQLite Internals".to_string(),
                ],
                growth: vec!["Formal Methods".to_string()],
            },
        )
        .expect("initial personal calibrate");
        assert!(first.is_personal);
        assert_eq!(first.primary_language, "en-US");

        // Partial update changing ONLY `--lang tr` preserves prior profile, mastery, and growth!
        let second = run_personal_calibrate_non_interactive(
            &ch,
            &PersonalCalibrateInput {
                lang: Some("tr".to_string()),
                ..PersonalCalibrateInput::default()
            },
        )
        .expect("partial --lang update");
        assert_eq!(second.primary_language, "tr");
        let loaded = PersonalProfile::load_for_cortex_home_nofollow(&ch)
            .unwrap()
            .unwrap();
        assert_eq!(
            loaded.identity.as_ref().unwrap().profile,
            "Staff Systems Engineer"
        );
        assert_eq!(loaded.identity.as_ref().unwrap().primary_language, "tr");
        assert!(loaded.identity.as_ref().unwrap().preserve_english_terms);
        assert_eq!(loaded.expertise_map.as_ref().unwrap().mastery.len(), 2);
        assert_eq!(
            loaded.expertise_map.as_ref().unwrap().active_growth.len(),
            1
        );

        // UID mismatch fails closed on write.
        let uid_err = write_personal_profile_yaml_for_uid(&ch, &loaded, u32::MAX)
            .expect_err("UID mismatch must fail closed");
        assert_eq!(uid_err.kind(), io::ErrorKind::PermissionDenied);

        // 5-question interactive wizard runs cleanly without project axiom/guardian prompts.
        let mut out_buf = Vec::new();
        let answers = "Principal Architect\ntr-TR\nn\nDistributed Systems:PRINCIPAL\neBPF:STAFF\n";
        let wiz = run_personal_calibrate_interactive(&ch, Cursor::new(answers), &mut out_buf)
            .expect("interactive wizard");
        assert_eq!(wiz.primary_language, "tr-TR");
        let prompt_text = String::from_utf8(out_buf).unwrap();
        assert!(prompt_text.contains("[1/5]"));
        assert!(prompt_text.contains("[5/5]"));
        assert!(!prompt_text.contains("DIL-01"));
        assert!(!prompt_text.contains("guardian_watch"));
        assert!(!prompt_text.contains("quorum"));

        let after_wiz = PersonalProfile::load_for_cortex_home_nofollow(&ch)
            .unwrap()
            .unwrap();
        assert_eq!(
            after_wiz.identity.as_ref().unwrap().profile,
            "Principal Architect"
        );
        assert_eq!(
            after_wiz.identity.as_ref().unwrap().primary_language,
            "tr-TR"
        );
        assert!(!after_wiz.identity.as_ref().unwrap().preserve_english_terms);
        assert_eq!(
            after_wiz.expertise_map.as_ref().unwrap().mastery[0].level,
            "PRINCIPAL"
        );
        assert_eq!(
            after_wiz.expertise_map.as_ref().unwrap().active_growth[0].target_level,
            "STAFF"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn interactive_personal_zpd_shows_current_domains_and_aborts_on_eof() {
        let mut out = Vec::new();
        let err = prompt_interactive_personal_zpd(None, Cursor::new(b""), &mut out)
            .expect_err("EOF must abort personal calibration instead of writing defaults");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        let existing = build_personal_profile_from_input(
            None,
            &PersonalCalibrateInput {
                mastery: vec!["Rust:STAFF".to_string()],
                growth: vec!["eBPF:ARCHITECT".to_string()],
                ..PersonalCalibrateInput::default()
            },
        )
        .expect("seed existing profile");
        let mut out2 = Vec::new();
        let _ = prompt_interactive_personal_zpd(
            Some(&existing),
            Cursor::new(b"\n\n\n\n\n"),
            &mut out2,
        )
        .expect("blank Enter keeps current values");
        let rendered = String::from_utf8(out2).unwrap();
        assert!(
            rendered.contains("[current: Rust:STAFF]"),
            "q4 must show current mastery: {rendered}"
        );
        assert!(
            rendered.contains("[current: eBPF:ARCHITECT]"),
            "q5 must show current active_growth: {rendered}"
        );
    }
}
