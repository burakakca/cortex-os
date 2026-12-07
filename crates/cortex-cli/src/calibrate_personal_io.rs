//! Hardened `$CORTEX_HOME/profile.yaml` rendering and atomic `0700`/`0600` `O_NOFOLLOW | O_NONBLOCK`
//! + EUID writer (`ADR-0003`, `ADR-0024` §4.2).

#![forbid(unsafe_code)]

use cortex_core::fs_safe::{
    create_dir_0700_nofollow, verify_no_symlink_chain_full, verify_path_euid_if_exists,
    write_atomic_nofollow_0600,
};
use cortex_core::yaml_lite::yaml_quote_string;
use cortex_core::{MAX_PERSONAL_PROFILE_BYTES, PersonalProfile};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Resolve personal `$CORTEX_HOME` directory without touching Git or `cwd`.
pub fn resolve_personal_cortex_home_path(explicit: Option<&Path>) -> io::Result<PathBuf> {
    if let Some(dir) = explicit {
        return Ok(dir.to_path_buf());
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

fn push_zpd_yaml_section<'a>(
    out: &mut String,
    section: &str,
    level_key: &str,
    entries: impl ExactSizeIterator<Item = (&'a str, &'a str)>,
) {
    if entries.len() == 0 {
        out.push_str(&format!("  {section}: []\n"));
        return;
    }
    out.push_str(&format!("  {section}:\n"));
    for (domain, level) in entries {
        out.push_str(&format!("    - domain: {}\n", yaml_quote_string(domain)));
        out.push_str(&format!(
            "      {level_key}: {}\n",
            yaml_quote_string(level)
        ));
    }
}

/// Render a strict non-normative `$CORTEX_HOME/profile.yaml` document (zero `axioms`,
/// `guardian_watch`, `preset`, `project_id`, or `scip_sensitivity`).
pub fn render_personal_profile_yaml(profile: &PersonalProfile) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("# $CORTEX_HOME/profile.yaml (personal ZPD & language overlay; non-normative)\n");
    out.push_str(&format!(
        "version: {}\n",
        yaml_quote_string(&profile.version)
    ));
    if let Some(ref id) = profile.identity {
        out.push_str("identity:\n");
        out.push_str(&format!("  profile: {}\n", yaml_quote_string(&id.profile)));
        out.push_str(&format!(
            "  primary_language: {}\n",
            yaml_quote_string(&id.primary_language)
        ));
        out.push_str(&format!(
            "  preserve_english_terms: {}\n",
            id.preserve_english_terms
        ));
    }
    if let Some(ref exp) = profile.expertise_map {
        out.push_str("expertise_map:\n");
        push_zpd_yaml_section(
            &mut out,
            "mastery",
            "level",
            exp.mastery
                .iter()
                .map(|m| (m.domain.as_str(), m.level.as_str())),
        );
        push_zpd_yaml_section(
            &mut out,
            "active_growth",
            "target_level",
            exp.active_growth
                .iter()
                .map(|g| (g.domain.as_str(), g.target_level.as_str())),
        );
    }
    out
}

/// Atomically write `<cortex_home>/profile.yaml` (`0700` dir, `0600` file, `O_NOFOLLOW | O_NONBLOCK`,
/// `create_new` CSPRNG atomic rename, full ancestor symlink-chain, and EUID ownership verification).
pub fn write_personal_profile_yaml(
    cortex_home: &Path,
    profile: &PersonalProfile,
) -> io::Result<PathBuf> {
    write_personal_profile_yaml_for_uid(cortex_home, profile, crate::ipc::current_euid())
}

/// EUID-parameterized atomic writer backing [`write_personal_profile_yaml`] for deterministic tests.
pub fn write_personal_profile_yaml_for_uid(
    cortex_home: &Path,
    profile: &PersonalProfile,
    expected_uid: u32,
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
    PersonalProfile::from_yaml_str(&content).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("personal profile.yaml round-trip failed: {e}"),
        )
    })?;

    let out_path = cortex_home.join("profile.yaml");
    verify_no_symlink_chain_full(&out_path)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;

    match fs::symlink_metadata(cortex_home) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            create_dir_0700_nofollow(cortex_home)?;
            verify_path_euid_if_exists(
                cortex_home,
                expected_uid,
                true,
                "personal profile directory",
            )?;
        }
        Err(e) => return Err(e),
        Ok(_) => {
            verify_path_euid_if_exists(
                cortex_home,
                expected_uid,
                true,
                "personal profile directory",
            )?;
            fs::set_permissions(cortex_home, fs::Permissions::from_mode(0o700))?;
        }
    }

    verify_path_euid_if_exists(&out_path, expected_uid, false, "personal profile.yaml")?;

    write_atomic_nofollow_0600(&out_path, content.as_bytes())?;
    Ok(out_path)
}
