//! Acceptance-tested, cryptographically signed Rule & ADR Cartridges (`RulePackManifest`,
//! `cortex rules pack verify` & `cortex rules pack install`).

#![forbid(unsafe_code)]

use crate::adr_registry::{
    AdrLintReport, AdrLintSeverity, AdrRegistryError, is_valid_adr_uid, lint_adr_markdown,
    normalize_external_adr_to_provisional, write_adr_bytes_atomic_nofollow,
};
use crate::ast_synthesis::{
    MAX_POLICY_RULE_YAML_BYTES, detect_ast_language_from_path, load_ast_rules_from_yaml_str,
    parse_support_lang_name, scan_source_with_ast_rules,
};
#[cfg(test)]
use crate::maintainers::sign_adr_test_ring;
use crate::maintainers::{MaintainersRegistry, sign_adr_ssh_keygen, verify_adr_signature};
use ast_grep_config::{GlobalRules, from_yaml_string};
use ast_grep_language::SupportLang;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::{fmt, io};

pub const MAX_RULE_PACK_BYTES: usize = 512 * 1024;
pub const RULE_PACK_SCHEMA_VERSION: &str = "1.0";

fn default_pack_schema_version() -> String { RULE_PACK_SCHEMA_VERSION.to_string() }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackAstFixture { pub path: String, pub content: String }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackAstRule {
    pub id: String,
    pub language: String,
    pub yaml: String,
    #[serde(default)]
    pub must_catch: Vec<PackAstFixture>,
    #[serde(default)]
    pub must_pass: Vec<PackAstFixture>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackAdrEntry { pub uid: String, pub filename: String, pub markdown: String }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePackManifest {
    #[serde(default = "default_pack_schema_version")]
    pub schema_version: String,
    pub pack_id: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default)]
    pub rules: Vec<PackAstRule>,
    #[serde(default)]
    pub adrs: Vec<PackAdrEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEvalSummary {
    pub rule_id: String,
    pub language: String,
    pub ok: bool,
    pub must_catch_total: usize,
    pub must_catch_matched: usize,
    pub must_pass_total: usize,
    pub must_pass_false_positives: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePackVerifyReport {
    pub ok: bool,
    pub pack_id: String,
    pub version: String,
    pub canonical_digest: String,
    pub signature_present: bool,
    pub signature_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_signer_id: Option<String>,
    pub rules_checked: usize,
    pub adrs_checked: usize,
    pub rule_results: Vec<RuleEvalSummary>,
    pub adr_reports: Vec<AdrLintReport>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPackArtifact {
    pub id_or_uid: String,
    pub rel_filename: String,
    pub blake3_hex: String,
    pub epistemic_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackInstallReceipt {
    pub schema_version: String,
    pub pack_id: String,
    pub version: String,
    pub canonical_digest: String,
    pub signature_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_signer_id: Option<String>,
    pub epistemic_status: String,
    pub installed_at: String,
    pub installed_rules: Vec<InstalledPackArtifact>,
    pub installed_adrs: Vec<InstalledPackArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RulePackError {
    Tamper(String),
    VerificationFailed(Box<RulePackVerifyReport>),
    IoOrUsage(String),
}

impl fmt::Display for RulePackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tamper(msg) => write!(f, "POLICY_TAMPER_DETECTED: {msg}"),
            Self::VerificationFailed(rep) => write!(f, "RULE_PACK_VERIFY_FAILED (`{}`): {}", rep.pack_id, rep.errors.join("; ")),
            Self::IoOrUsage(msg) => f.write_str(msg),
        }
    }
}
impl std::error::Error for RulePackError {}

#[derive(Serialize)]
struct CanonicalPackSigningView<'a> {
    schema_version: &'a str, pack_id: &'a str, version: &'a str, description: &'a str,
    rules: &'a [PackAstRule], adrs: &'a [PackAdrEntry],
}

/// Deterministic `BLAKE3` 64-hex digest over `pack_id`, `version`, `rules`, and `adrs`.
pub fn canonical_pack_signing_payload(pack: &RulePackManifest) -> String {
    let view = CanonicalPackSigningView {
        schema_version: pack.schema_version.trim(), pack_id: pack.pack_id.trim(),
        version: pack.version.trim(), description: pack.description.trim(),
        rules: &pack.rules, adrs: &pack.adrs,
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cortex-rule-pack-v1\0");
    hasher.update(&serde_json::to_vec(&view).unwrap_or_default());
    hasher.finalize().to_hex().to_string()
}

/// Sign `pack` in-place using an Ed25519 SSH private key via `ssh-keygen -Y sign`.
pub fn sign_rule_pack_ssh_keygen(
    pack: &mut RulePackManifest,
    privkey_path: &Path,
    maintainer_id: &str,
) -> io::Result<String> {
    let sig = sign_adr_ssh_keygen(
        privkey_path,
        &pack.pack_id,
        &canonical_pack_signing_payload(pack),
    )?;
    pack.signer_id = Some(maintainer_id.trim().to_string());
    pack.signature = Some(sig.clone());
    Ok(sig)
}

/// Sign `pack` in-place using the deterministic keyed-`BLAKE3` test ring (unit tests only).
#[cfg(test)]
pub fn sign_rule_pack_test_ring(pack: &mut RulePackManifest, maintainer_id: &str, key: &[u8; 32]) -> String {
    let sig = sign_adr_test_ring(maintainer_id, key, &pack.pack_id, &canonical_pack_signing_payload(pack));
    pack.signer_id = Some(maintainer_id.trim().to_string());
    pack.signature = Some(sig.clone());
    sig
}

fn is_safe_slug(s: &str, allow_dot: bool) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('.')
        && !s.contains("..")
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || (allow_dot && c == '.'))
}

fn is_safe_adr_filename(filename: &str) -> bool {
    if filename.is_empty() || filename.len() > 128 || filename.contains(['\0', '\\', '/']) {
        return false;
    }
    let p = Path::new(filename);
    let mut comps = p.components();
    matches!(comps.next(), Some(Component::Normal(_)))
        && comps.next().is_none()
        && p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("md"))
}

fn fallback_fixture_path_for_lang(lang: SupportLang) -> &'static str {
    match lang {
        SupportLang::TypeScript => "__pack_fixture__.ts",
        SupportLang::Tsx => "__pack_fixture__.tsx",
        SupportLang::JavaScript => "__pack_fixture__.js",
        SupportLang::Rust => "__pack_fixture__.rs",
        SupportLang::Python => "__pack_fixture__.py",
        SupportLang::Go => "__pack_fixture__.go",
        _ => "__pack_fixture__.ts",
    }
}

fn is_macos_system_root_symlink(p: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        if p == Path::new("/var") {
            return fs::read_link(p)
                .is_ok_and(|t| t == Path::new("private/var") || t == Path::new("/private/var"));
        }
        if p == Path::new("/tmp") {
            return fs::read_link(p)
                .is_ok_and(|t| t == Path::new("private/tmp") || t == Path::new("/private/tmp"));
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = p;
    false
}

/// Verify the FULL ancestor directory chain (grandparent, parent, and leaf) via `symlink_metadata`
/// so symlinked grandparent or parent directories cannot escape workspace boundaries.
pub fn verify_no_symlink_chain(path: &Path) -> Result<(), String> {
    let mut acc = PathBuf::new();
    for comp in path.components() {
        acc.push(comp);
        if matches!(comp, Component::RootDir | Component::Prefix(_) | Component::CurDir) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&acc)
            && meta.file_type().is_symlink()
            && !is_macos_system_root_symlink(&acc)
        {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked path component `{}`",
                acc.display()
            ));
        }
    }
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlinked path `{}`",
            path.display()
        ));
    }
    Ok(())
}

/// Load a `RulePackManifest` (`YAML` or `JSON`, `<= 512 KiB`) via `symlink_metadata` + `O_NOFOLLOW | O_NONBLOCK`.
pub fn load_rule_pack_nofollow(path: &Path) -> Result<RulePackManifest, String> {
    verify_no_symlink_chain(path)?;
    if let Err(e) = fs::symlink_metadata(path) {
        return Err(if e.kind() == io::ErrorKind::NotFound {
            format!("rule pack not found: `{}`", path.display())
        } else {
            format!("cannot stat `{}`: {e}", path.display())
        });
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) || e.kind() == io::ErrorKind::PermissionDenied {
                format!("POLICY_TAMPER_DETECTED: cannot open `{}` safely: {e}", path.display())
            } else {
                format!("cannot open `{}`: {e}", path.display())
            }
        })?;
    let meta = file.metadata().map_err(|e| format!("metadata failed on `{}`: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("POLICY_TAMPER_DETECTED: `{}` is not a regular file", path.display()));
    }
    if meta.len() > MAX_RULE_PACK_BYTES as u64 {
        return Err(format!("rule pack `{}` exceeds {MAX_RULE_PACK_BYTES} B limit", path.display()));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut file).take((MAX_RULE_PACK_BYTES + 1) as u64).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    if buf.len() > MAX_RULE_PACK_BYTES {
        return Err(format!("rule pack `{}` read exceeded {MAX_RULE_PACK_BYTES} B limit", path.display()));
    }
    let raw = String::from_utf8(buf).map_err(|e| format!("non-UTF8 rule pack `{}`: {e}", path.display()))?;
    serde_yaml::from_str::<RulePackManifest>(&raw)
        .map_err(|e| format!("invalid rule pack manifest `{}`: {e}", path.display()))
}

fn evaluate_single_pack_rule(rule: &PackAstRule) -> RuleEvalSummary {
    let mut errors = Vec::new();
    let fail = |errors: Vec<String>| RuleEvalSummary {
        rule_id: rule.id.clone(),
        language: rule.language.clone(),
        ok: false,
        must_catch_total: rule.must_catch.len(),
        must_catch_matched: 0,
        must_pass_total: rule.must_pass.len(),
        must_pass_false_positives: 0,
        errors,
    };
    if !is_safe_slug(&rule.id, false) {
        errors.push(format!("rule id `{}` contains unsafe characters", rule.id));
    }
    if rule.yaml.len() > MAX_POLICY_RULE_YAML_BYTES {
        errors.push(format!("rule `{}` YAML exceeds {MAX_POLICY_RULE_YAML_BYTES} B limit", rule.id));
    }
    let Some(expected_lang) = parse_support_lang_name(&rule.language) else {
        errors.push(format!("rule `{}` uses unsupported language `{}`", rule.id, rule.language));
        return fail(errors);
    };
    match from_yaml_string::<SupportLang>(&rule.yaml, &GlobalRules::default()) {
        Ok(cfgs) if cfgs.len() == 1 => {
            if cfgs[0].id != rule.id {
                errors.push(format!("rule `{}` id disagrees with YAML id `{}`", rule.id, cfgs[0].id));
            }
            if cfgs[0].language != expected_lang {
                errors.push(format!("rule `{}` language disagrees with YAML language", rule.id));
            }
        }
        Ok(cfgs) => errors.push(format!("rule `{}` must define 1 ast-grep rule (got {})", rule.id, cfgs.len())),
        Err(e) => errors.push(format!("rule `{}` invalid ast-grep YAML: {e}", rule.id)),
    }
    let compiled = match load_ast_rules_from_yaml_str(&rule.yaml, &rule.id) {
        Ok(c) if c.len() == 1 => c,
        Ok(c) => {
            if errors.is_empty() {
                errors.push(format!("rule `{}` compiled {} rules (expected 1)", rule.id, c.len()));
            }
            return fail(errors);
        }
        Err(e) => {
            errors.push(e);
            return fail(errors);
        }
    };
    if rule.must_catch.is_empty() {
        errors.push(format!("rule `{}` must provide >= 1 `must_catch` fixture", rule.id));
    }

    let resolve_fix = |path: &str, errs: &mut Vec<String>, label: &str| -> Option<String> {
        match detect_ast_language_from_path(path) {
            Some(fl) if fl != expected_lang => {
                errs.push(format!("rule `{}` {label} `{path}` language mismatch", rule.id));
                None
            }
            Some(_) => Some(path.to_string()),
            None => Some(fallback_fixture_path_for_lang(expected_lang).to_string()),
        }
    };

    let mut must_catch_matched = 0usize;
    for (idx, fix) in rule.must_catch.iter().enumerate() {
        if fix.content.trim().is_empty() {
            errors.push(format!("rule `{}` must_catch[{idx}] is empty", rule.id));
            continue;
        }
        let Some(eff) = resolve_fix(&fix.path, &mut errors, "must_catch") else { continue };
        if !scan_source_with_ast_rules(&eff, &fix.content, &compiled).is_empty() {
            must_catch_matched += 1;
        } else {
            errors.push(format!("rule `{}` must_catch[{idx}] (`{}`) matched 0 times", rule.id, fix.path));
        }
    }

    let mut must_pass_false_positives = 0usize;
    for (idx, fix) in rule.must_pass.iter().enumerate() {
        if fix.content.trim().is_empty() {
            errors.push(format!("rule `{}` must_pass[{idx}] is empty", rule.id));
            continue;
        }
        let Some(eff) = resolve_fix(&fix.path, &mut errors, "must_pass") else { continue };
        let hits = scan_source_with_ast_rules(&eff, &fix.content, &compiled);
        if !hits.is_empty() {
            must_pass_false_positives += 1;
            errors.push(format!("rule `{}` false-positive on must_pass[{idx}] (`{}`)", rule.id, fix.path));
        }
    }

    let ok = errors.is_empty()
        && !rule.must_catch.is_empty()
        && must_catch_matched == rule.must_catch.len()
        && must_pass_false_positives == 0;
    RuleEvalSummary {
        rule_id: rule.id.clone(), language: rule.language.clone(), ok,
        must_catch_total: rule.must_catch.len(), must_catch_matched,
        must_pass_total: rule.must_pass.len(), must_pass_false_positives, errors,
    }
}

/// Verify signature authenticity, execute `ast-grep` acceptance fixtures, and lint bundled ADRs.
pub fn verify_rule_pack(
    pack: &RulePackManifest,
    maintainers_opt: Option<&MaintainersRegistry>,
    now_iso: &str,
) -> RulePackVerifyReport {
    verify_rule_pack_with_policy(pack, maintainers_opt, false, now_iso)
}

/// Verify signature authenticity (optionally requiring a verified active maintainer signature
/// fail-closed), execute `ast-grep` acceptance fixtures, and lint bundled ADRs.
pub fn verify_rule_pack_with_policy(
    pack: &RulePackManifest,
    maintainers_opt: Option<&MaintainersRegistry>,
    require_signature: bool,
    now_iso: &str,
) -> RulePackVerifyReport {
    let mut errors = Vec::new();
    let canonical_digest = canonical_pack_signing_payload(pack);
    if !is_safe_slug(pack.pack_id.trim(), true) { errors.push(format!("invalid `pack_id` `{}`", pack.pack_id)); }
    if pack.version.trim().is_empty() { errors.push("`version` must not be empty".to_string()); }
    if pack.rules.is_empty() && pack.adrs.is_empty() {
        errors.push("rule pack must contain at least one rule or ADR".to_string());
    }

    let sig_opt = pack.signature.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let signature_present = sig_opt.is_some();
    let active_reg = maintainers_opt.filter(|r| !r.maintainers.is_empty());
    let (mut signature_verified, mut verified_signer_id) = (false, None);
    if let Some(sig) = sig_opt {
        if let Some(reg) = active_reg {
            match verify_adr_signature(reg, pack.pack_id.trim(), &canonical_digest, sig, pack.signer_id.as_deref(), now_iso) {
                Some(signer) => { signature_verified = true; verified_signer_id = Some(signer); }
                None => errors.push("PACK_SIGNATURE_INVALID: signature failed or signer revoked".to_string()),
            }
        } else {
            errors.push("PACK_SIGNATURE_UNVERIFIABLE: signature present but _genesis/maintainers.toml is missing or empty".to_string());
        }
    }
    if require_signature {
        if active_reg.is_none() {
            errors.push("SIGNATURE_REQUIRED: _genesis/maintainers.toml is missing or contains no maintainers".to_string());
        } else if !signature_verified {
            errors.push("SIGNATURE_REQUIRED: pack lacks a verified active maintainer signature".to_string());
        }
    }

    let (mut seen_rules, mut rule_results) = (HashSet::new(), Vec::with_capacity(pack.rules.len()));
    for rule in &pack.rules {
        if !seen_rules.insert(rule.id.clone()) { errors.push(format!("duplicate rule id `{}` in pack", rule.id)); }
        let summary = evaluate_single_pack_rule(rule);
        if !summary.ok { errors.extend(summary.errors.iter().cloned()); }
        rule_results.push(summary);
    }

    let (mut seen_adrs, mut adr_reports) = (HashSet::new(), Vec::with_capacity(pack.adrs.len()));
    for adr in &pack.adrs {
        if !is_valid_adr_uid(&adr.uid) { errors.push(format!("invalid ADR uid `{}` in pack", adr.uid)); }
        if !seen_adrs.insert(adr.uid.clone()) { errors.push(format!("duplicate ADR uid `{}` in pack", adr.uid)); }
        if !is_safe_adr_filename(&adr.filename) { errors.push(format!("unsafe ADR filename `{}`", adr.filename)); }
        let rep = lint_adr_markdown(&adr.markdown, &adr.filename);
        if rep.uid.as_deref() != Some(adr.uid.as_str()) {
            errors.push(format!("ADR `{}` frontmatter uid != manifest uid `{}`", adr.filename, adr.uid));
        }
        for finding in &rep.findings {
            if finding.severity == AdrLintSeverity::Error
                && finding.code != "UNAPPROVED_EPISTEMIC_STATUS"
            {
                errors.push(format!("[{}] {}", finding.code, finding.message));
            }
        }
        adr_reports.push(rep);
    }

    RulePackVerifyReport {
        ok: errors.is_empty(), pack_id: pack.pack_id.clone(), version: pack.version.clone(),
        canonical_digest, signature_present, signature_verified, verified_signer_id,
        rules_checked: pack.rules.len(), adrs_checked: pack.adrs.len(), rule_results, adr_reports, errors,
    }
}

fn map_adr_write_err(err: AdrRegistryError) -> RulePackError {
    match err {
        AdrRegistryError::Tamper(m) => RulePackError::Tamper(m),
        other => RulePackError::IoOrUsage(other.to_string()),
    }
}

fn write_artifact_nofollow(dest_dir: &Path, id_or_uid: String, rel_filename: String, content: &[u8]) -> Result<InstalledPackArtifact, RulePackError> {
    let out_path = dest_dir.join(&rel_filename);
    verify_no_symlink_chain(&out_path).map_err(RulePackError::Tamper)?;
    write_adr_bytes_atomic_nofollow(&out_path, content).map_err(map_adr_write_err)?;
    Ok(InstalledPackArtifact {
        id_or_uid,
        rel_filename,
        blake3_hex: blake3::hash(content).to_hex().to_string(),
        epistemic_status: "PROVISIONAL".to_string(),
    })
}

/// Verify `pack` (requiring a valid maintainer signature by default) and atomically install rules,
/// `PROVISIONAL`-normalized ADRs, and `pack-receipt.json`.
pub fn install_rule_pack_provisional(
    pack: &RulePackManifest,
    dest_rules_dir: &Path,
    dest_adr_dir: &Path,
    receipt_path: &Path,
    maintainers_opt: Option<&MaintainersRegistry>,
    now_iso: &str,
) -> Result<PackInstallReceipt, RulePackError> {
    install_rule_pack_provisional_with_policy(
        pack,
        dest_rules_dir,
        dest_adr_dir,
        receipt_path,
        maintainers_opt,
        true,
        now_iso,
    )
}

/// Verify `pack` with explicit signature policy and atomically install rules, `PROVISIONAL` ADRs,
/// and `pack-receipt.json` after full ancestor symlink validation.
///
/// Refuses to overwrite existing `.cortex/rules/<id>.yml` (or `.yaml`) files by default (`allow_overwrite = false`).
pub fn install_rule_pack_provisional_with_policy(
    pack: &RulePackManifest,
    dest_rules_dir: &Path,
    dest_adr_dir: &Path,
    receipt_path: &Path,
    maintainers_opt: Option<&MaintainersRegistry>,
    require_signature: bool,
    now_iso: &str,
) -> Result<PackInstallReceipt, RulePackError> {
    install_rule_pack_provisional_with_options(
        pack,
        dest_rules_dir,
        dest_adr_dir,
        receipt_path,
        maintainers_opt,
        require_signature,
        false,
        now_iso,
    )
}

/// Verify `pack` with explicit signature and overwrite policies and atomically install rules,
/// `PROVISIONAL` ADRs, and `pack-receipt.json` after full ancestor symlink validation.
#[allow(clippy::too_many_arguments)]
pub fn install_rule_pack_provisional_with_options(
    pack: &RulePackManifest,
    dest_rules_dir: &Path,
    dest_adr_dir: &Path,
    receipt_path: &Path,
    maintainers_opt: Option<&MaintainersRegistry>,
    require_signature: bool,
    allow_overwrite: bool,
    now_iso: &str,
) -> Result<PackInstallReceipt, RulePackError> {
    for target in [dest_rules_dir, dest_adr_dir, receipt_path] {
        verify_no_symlink_chain(target).map_err(RulePackError::Tamper)?;
    }
    if let Some(bad) = pack.rules.iter().find(|r| !is_safe_slug(&r.id, false)) {
        return Err(RulePackError::Tamper(format!("unsafe rule id `{}`", bad.id)));
    }
    if let Some(bad) = pack.adrs.iter().find(|a| !is_valid_adr_uid(&a.uid) || !is_safe_adr_filename(&a.filename)) {
        return Err(RulePackError::Tamper(format!("unsafe ADR `{}` / `{}`", bad.uid, bad.filename)));
    }
    if !allow_overwrite {
        for rule in &pack.rules {
            for ext in ["yml", "yaml"] {
                let candidate = dest_rules_dir.join(format!("{}.{ext}", rule.id));
                match fs::symlink_metadata(&candidate) {
                    Ok(_) => {
                        return Err(RulePackError::Tamper(format!(
                            "POLICY_TAMPER_DETECTED: refusing to overwrite existing rule `{}` without explicit --force authorization",
                            candidate.display()
                        )));
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(RulePackError::IoOrUsage(format!(
                            "failed inspecting existing rule `{}`: {e}",
                            candidate.display()
                        )));
                    }
                }
            }
        }
    }
    let report = verify_rule_pack_with_policy(pack, maintainers_opt, require_signature, now_iso);
    if !report.ok {
        return Err(RulePackError::VerificationFailed(Box::new(report)));
    }

    let mut normalized_adrs = Vec::with_capacity(pack.adrs.len());
    for adr in &pack.adrs {
        let (rendered, parsed_uid) = normalize_external_adr_to_provisional(&adr.markdown, &adr.filename).map_err(|rep| {
            let mut fail_rep = report.clone();
            fail_rep.ok = false;
            fail_rep.errors.extend(rep.findings.iter().map(|f| format!("[{}] {}", f.code, f.message)));
            RulePackError::VerificationFailed(Box::new(fail_rep))
        })?;
        if parsed_uid != adr.uid {
            return Err(RulePackError::Tamper(format!("ADR uid mismatch `{parsed_uid}` != `{}`", adr.uid)));
        }
        normalized_adrs.push((adr.uid.clone(), rendered));
    }

    let mut installed_rules = Vec::with_capacity(pack.rules.len());
    for rule in &pack.rules {
        let content = if rule.yaml.ends_with('\n') { rule.yaml.clone() } else { format!("{}\n", rule.yaml) };
        installed_rules.push(write_artifact_nofollow(dest_rules_dir, rule.id.clone(), format!("{}.yml", rule.id), content.as_bytes())?);
    }
    let mut installed_adrs = Vec::with_capacity(normalized_adrs.len());
    for (uid, rendered) in normalized_adrs {
        let fname = format!("{uid}.md");
        installed_adrs.push(write_artifact_nofollow(dest_adr_dir, uid, fname, rendered.as_bytes())?);
    }

    let receipt = PackInstallReceipt {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: pack.pack_id.clone(),
        version: pack.version.clone(),
        canonical_digest: report.canonical_digest,
        signature_verified: report.signature_verified,
        verified_signer_id: report.verified_signer_id,
        epistemic_status: "PROVISIONAL".to_string(),
        installed_at: now_iso.to_string(),
        installed_rules,
        installed_adrs,
    };
    let mut receipt_json = serde_json::to_string_pretty(&receipt)
        .map_err(|e| RulePackError::IoOrUsage(format!("serialize receipt failed: {e}")))?;
    receipt_json.push('\n');
    verify_no_symlink_chain(receipt_path).map_err(RulePackError::Tamper)?;
    write_adr_bytes_atomic_nofollow(receipt_path, receipt_json.as_bytes()).map_err(map_adr_write_err)?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn rejects_symlinked_grandparent_and_missing_maintainers_fail_closed() {
        let tmp = std::env::temp_dir().join(format!("cx_rule_pack_34_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let outside = tmp.join("outside");
        fs::create_dir_all(outside.join("real_child")).expect("mkdir outside");
        let sym_gp = tmp.join("sym_gp");
        symlink(&outside, &sym_gp).expect("symlink grandparent");

        // Symlinked grandparent with real existing child dir MUST be caught!
        let escaped_file = sym_gp.join("real_child/pack.yaml");
        fs::write(outside.join("real_child/pack.yaml"), "pack_id: x\n").expect("write");
        let err = load_rule_pack_nofollow(&escaped_file).expect_err("grandparent symlink must fail");
        assert!(err.contains("POLICY_TAMPER_DETECTED"), "got: {err}");

        // Signature required + missing or empty maintainers.toml fails closed!
        let pack = RulePackManifest {
            schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
            pack_id: "unsigned-pack".to_string(),
            version: "1.0.0".to_string(),
            description: String::new(),
            signer_id: None,
            signature: None,
            rules: vec![],
            adrs: vec![PackAdrEntry {
                uid: "ADR-034".to_string(),
                filename: "ADR-034.md".to_string(),
                markdown: "---\nuid: ADR-034\nepistemic_status: PROVISIONAL\n---\n\nSafe ADR.\n".to_string(),
            }],
        };
        let rep_none = verify_rule_pack_with_policy(&pack, None, true, "2026-11-23T00:00:00Z");
        assert!(!rep_none.ok);
        assert!(rep_none.errors.iter().any(|e| e.contains("SIGNATURE_REQUIRED")));

        let empty_reg = MaintainersRegistry::default();
        let rep_empty = verify_rule_pack_with_policy(&pack, Some(&empty_reg), true, "2026-11-23T00:00:00Z");
        assert!(!rep_empty.ok);
        assert!(rep_empty.errors.iter().any(|e| e.contains("SIGNATURE_REQUIRED")));

        // Fake signature with missing maintainers.toml fails closed even without require_signature!
        let mut fake_signed = pack.clone();
        fake_signed.signature = Some("-----BEGIN SSH SIGNATURE-----\nFAKE\n-----END SSH SIGNATURE-----".to_string());
        let rep_fake = verify_rule_pack(&fake_signed, None, "2026-11-23T00:00:00Z");
        assert!(!rep_fake.ok);
        assert!(rep_fake.errors.iter().any(|e| e.contains("PACK_SIGNATURE_UNVERIFIABLE")));

        let _ = fs::remove_dir_all(&tmp);
    }
}
