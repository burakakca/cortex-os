//! Strict `RulePackManifest` v1.0 / v1.1 parser (with raw-key anti-smuggling), signature
//! verification, `ast-grep` acceptance-fixture execution, bundled `CortexPack` digest verification,
//! and ADR linting (`ADR-0004`, `ADR-0025` §1).

#![forbid(unsafe_code)]

use super::parser::parse_rule_pack_manifest_str;
use super::signing::canonical_pack_digest;
use super::{
    MAX_RULE_PACK_ADRS, MAX_RULE_PACK_CRITIC_PACKS, MAX_RULE_PACK_RULES, MAX_RULE_PACK_TAGS,
    PackAstRule, RULE_PACK_SCHEMA_VERSION, RULE_PACK_SCHEMA_VERSION_V1, RuleEvalSummary,
    RulePackManifest, RulePackVerifyReport, is_safe_leaf_filename, is_valid_pack_id,
    is_valid_pack_tag, is_valid_pack_version, is_valid_rule_slug,
};
use crate::adr_registry::{AdrLintSeverity, is_valid_adr_uid, lint_adr_markdown};
use crate::ast_synthesis::{
    INVALID_YAML_RULE_SEVERITY, MAX_POLICY_RULE_YAML_BYTES, detect_ast_language_from_path,
    extract_yaml_rule_severities_from_str, load_ast_rules_from_yaml_str, parse_support_lang_name,
    rule_language_matches_file, scan_source_with_ast_rules,
};
use crate::critic::{compute_cortex_pack_canonical_json_and_digest, validate_cortex_pack_schema};
use crate::ipc_auth::constant_time_eq;
use crate::maintainers::{MaintainersRegistry, verify_adr_signature, verify_rule_pack_v1_1_sshsig};
use ast_grep_config::{GlobalRules, from_yaml_string};
use ast_grep_language::SupportLang;
use std::collections::HashSet;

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

fn validate_pack_rule_ast_yaml(rule: &PackAstRule, expected_lang: SupportLang, errors: &mut Vec<String>) {
    let sanitized_yaml = match crate::yaml_rule_severity::prepare_ast_grep_yaml_from_str(&rule.yaml, &rule.id) {
        Ok((yaml, _)) => yaml,
        Err(e) => {
            errors.push(e);
            return;
        }
    };
    match from_yaml_string::<SupportLang>(&sanitized_yaml, &GlobalRules::default()) {
        Ok(cfgs) if cfgs.len() == 1 => {
            if cfgs[0].id != rule.id {
                errors.push(format!(
                    "rule `{}` id disagrees with YAML id `{}`",
                    rule.id, cfgs[0].id
                ));
            }
            if cfgs[0].language != expected_lang {
                errors.push(format!("rule `{}` language disagrees with YAML language", rule.id));
            }
        }
        Ok(cfgs) => errors.push(format!(
            "rule `{}` must define 1 ast-grep rule (got {})",
            rule.id,
            cfgs.len()
        )),
        Err(e) => errors.push(format!("rule `{}` invalid ast-grep YAML: {e}", rule.id)),
    }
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
    if !is_valid_rule_slug(&rule.id) {
        errors.push(format!("rule id `{}` contains unsafe characters", rule.id));
    }
    if rule.yaml.len() > MAX_POLICY_RULE_YAML_BYTES {
        errors.push(format!(
            "rule `{}` YAML exceeds {MAX_POLICY_RULE_YAML_BYTES} B limit",
            rule.id
        ));
    }
    let Some(expected_lang) = parse_support_lang_name(&rule.language) else {
        errors.push(format!(
            "rule `{}` uses unsupported language `{}`",
            rule.id, rule.language
        ));
        return fail(errors);
    };
    match extract_yaml_rule_severities_from_str(&rule.yaml, &rule.id) {
        Ok(sevs) => {
            for (rid, sev) in sevs {
                if sev == INVALID_YAML_RULE_SEVERITY {
                    errors.push(format!(
                        "rule `{rid}` specifies invalid empty or non-string `severity`"
                    ));
                }
            }
        }
        Err(e) => errors.push(e),
    }
    validate_pack_rule_ast_yaml(rule, expected_lang, &mut errors);
    let compiled = match load_ast_rules_from_yaml_str(&rule.yaml, &rule.id) {
        Ok(c) if c.len() == 1 => c,
        Ok(c) => {
            if errors.is_empty() {
                errors.push(format!(
                    "rule `{}` compiled {} rules (expected 1)",
                    rule.id,
                    c.len()
                ));
            }
            return fail(errors);
        }
        Err(e) => {
            errors.push(e);
            return fail(errors);
        }
    };
    if rule.must_catch.is_empty() {
        errors.push(format!(
            "rule `{}` must provide >= 1 `must_catch` fixture",
            rule.id
        ));
    }

    let resolve_fix = |path: &str, errs: &mut Vec<String>, label: &str| -> Option<String> {
        match detect_ast_language_from_path(path) {
            Some(fl) if !rule_language_matches_file(expected_lang, fl, path) => {
                errs.push(format!(
                    "rule `{}` {label} `{path}` language mismatch",
                    rule.id
                ));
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
        let Some(eff) = resolve_fix(&fix.path, &mut errors, "must_catch") else {
            continue;
        };
        if !scan_source_with_ast_rules(&eff, &fix.content, &compiled).is_empty() {
            must_catch_matched += 1;
        } else {
            errors.push(format!(
                "rule `{}` must_catch[{idx}] (`{}`) matched 0 times",
                rule.id, fix.path
            ));
        }
    }

    let mut must_pass_false_positives = 0usize;
    for (idx, fix) in rule.must_pass.iter().enumerate() {
        if fix.content.trim().is_empty() {
            errors.push(format!("rule `{}` must_pass[{idx}] is empty", rule.id));
            continue;
        }
        let Some(eff) = resolve_fix(&fix.path, &mut errors, "must_pass") else {
            continue;
        };
        let hits = scan_source_with_ast_rules(&eff, &fix.content, &compiled);
        if !hits.is_empty() {
            must_pass_false_positives += 1;
            errors.push(format!(
                "rule `{}` false-positive on must_pass[{idx}] (`{}`)",
                rule.id, fix.path
            ));
        }
    }

    let ok = errors.is_empty()
        && !rule.must_catch.is_empty()
        && must_catch_matched == rule.must_catch.len()
        && must_pass_false_positives == 0;
    RuleEvalSummary {
        rule_id: rule.id.clone(),
        language: rule.language.clone(),
        ok,
        must_catch_total: rule.must_catch.len(),
        must_catch_matched,
        must_pass_total: rule.must_pass.len(),
        must_pass_false_positives,
        errors,
    }
}

/// Parse raw YAML/JSON text (with raw-key v1.0 anti-smuggling) and verify the resulting pack.
pub fn verify_rule_pack_str_with_policy(
    raw: &str,
    source_hint: &str,
    maintainers_opt: Option<&MaintainersRegistry>,
    require_signature: bool,
    now_iso: &str,
) -> Result<RulePackVerifyReport, String> {
    let pack = parse_rule_pack_manifest_str(raw, source_hint)?;
    Ok(verify_rule_pack_with_policy(
        &pack,
        maintainers_opt,
        require_signature,
        now_iso,
    ))
}

/// Verify signature authenticity, execute `ast-grep` acceptance fixtures, validate bundled
/// `CortexPack` cartridges, and lint bundled ADRs.
pub fn verify_rule_pack(
    pack: &RulePackManifest,
    maintainers_opt: Option<&MaintainersRegistry>,
    now_iso: &str,
) -> RulePackVerifyReport {
    verify_rule_pack_with_policy(pack, maintainers_opt, false, now_iso)
}

fn validate_bundled_critic_packs(pack: &RulePackManifest, errors: &mut Vec<String>) {
    let mut seen_critic_ids = HashSet::with_capacity(pack.critic_packs.len());
    for cp in &pack.critic_packs {
        if !seen_critic_ids.insert(cp.pack_id.to_ascii_lowercase()) {
            errors.push(format!(
                "duplicate bundled critic_pack `pack_id` `{}` (case-insensitive)",
                cp.pack_id
            ));
        }
        if let Err(e) = validate_cortex_pack_schema(cp, &cp.pack_id) {
            errors.push(format!("bundled critic_pack `{}` invalid: {e}", cp.pack_id));
            continue;
        }
        if let Some(ref claimed_raw) = cp.blake3 {
            let claimed = claimed_raw.trim().to_ascii_lowercase();
            match compute_cortex_pack_canonical_json_and_digest(cp) {
                Ok((_json, actual)) => {
                    if claimed.is_empty()
                        || !constant_time_eq(claimed.as_bytes(), actual.as_bytes())
                    {
                        errors.push(format!(
                            "BUNDLED_CRITIC_PACK_DIGEST_MISMATCH: critic_pack `{}` expected `{claimed}`, computed `{actual}`",
                            cp.pack_id
                        ));
                    }
                }
                Err(e) => errors.push(format!(
                    "bundled critic_pack `{}` canonical digest failed: {e}",
                    cp.pack_id
                )),
            }
        }
    }
}

fn verify_pack_signature_state(
    pack: &RulePackManifest,
    canonical_digest: &str,
    maintainers_opt: Option<&MaintainersRegistry>,
    require_signature: bool,
    now_iso: &str,
    errors: &mut Vec<String>,
) -> (bool, bool, Option<String>) {
    let sig_opt = pack
        .signature
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let signature_present = sig_opt.is_some();
    let active_reg = maintainers_opt.filter(|r| !r.maintainers.is_empty());
    let (mut signature_verified, mut verified_signer_id) = (false, None);
    if let Some(sig) = sig_opt {
        if let Some(reg) = active_reg {
            let verified_opt = if canonical_digest.is_empty() {
                None
            } else if pack.schema_version == RULE_PACK_SCHEMA_VERSION_V1 {
                verify_adr_signature(
                    reg,
                    pack.pack_id.trim(),
                    canonical_digest,
                    sig,
                    pack.signer_id.as_deref(),
                    now_iso,
                )
            } else if pack.schema_version == RULE_PACK_SCHEMA_VERSION {
                verify_rule_pack_v1_1_sshsig(
                    reg,
                    pack.pack_id.trim(),
                    canonical_digest,
                    sig,
                    pack.signer_id.as_deref(),
                    now_iso,
                )
            } else {
                None
            };
            match verified_opt {
                Some(signer) => {
                    signature_verified = true;
                    verified_signer_id = Some(signer);
                }
                None => errors
                    .push("PACK_SIGNATURE_INVALID: signature failed or signer revoked".to_string()),
            }
        } else {
            errors.push(
                "PACK_SIGNATURE_UNVERIFIABLE: signature present but _genesis/maintainers.toml is missing or empty"
                    .to_string(),
            );
        }
    }
    if require_signature {
        if active_reg.is_none() {
            errors.push(
                "SIGNATURE_REQUIRED: _genesis/maintainers.toml is missing or contains no maintainers"
                    .to_string(),
            );
        } else if !signature_verified {
            errors.push(
                "SIGNATURE_REQUIRED: pack lacks a verified active maintainer signature".to_string(),
            );
        }
    }
    (signature_present, signature_verified, verified_signer_id)
}

/// Verify signature authenticity (optionally requiring a verified active maintainer signature
/// fail-closed), schema bounds, `ast-grep` acceptance fixtures, bundled `CortexPack` digests,
/// and bundled ADR lint rules (`ADR-0004`, `ADR-0025`).
pub fn verify_rule_pack_with_policy(
    pack: &RulePackManifest,
    maintainers_opt: Option<&MaintainersRegistry>,
    require_signature: bool,
    now_iso: &str,
) -> RulePackVerifyReport {
    let mut errors = Vec::new();
    let valid_schema_ver = matches!(
        pack.schema_version.as_str(),
        RULE_PACK_SCHEMA_VERSION_V1 | RULE_PACK_SCHEMA_VERSION
    );
    if !valid_schema_ver {
        errors.push(format!(
            "unsupported `schema_version` `{}` (expected exact `1.0` or `1.1`)",
            pack.schema_version
        ));
    }
    if pack.schema_version == RULE_PACK_SCHEMA_VERSION_V1
        && (!pack.tags.is_empty() || !pack.critic_packs.is_empty())
    {
        errors.push(
            "schema_version `1.0` pack must not contain v1.1 `tags` or `critic_packs`".to_string(),
        );
    }
    if !is_valid_pack_id(&pack.pack_id) {
        errors.push(format!("invalid `pack_id` `{}`", pack.pack_id));
    }
    if !is_valid_pack_version(&pack.version) {
        errors.push(format!(
            "invalid `version` `{}` (expected bounded ASCII [A-Za-z0-9._+-])",
            pack.version
        ));
    }
    if pack.tags.len() > MAX_RULE_PACK_TAGS {
        errors.push(format!(
            "pack `tags` has {} entries (max {MAX_RULE_PACK_TAGS})",
            pack.tags.len()
        ));
    }
    let mut seen_tags = HashSet::with_capacity(pack.tags.len());
    for tag in &pack.tags {
        if !is_valid_pack_tag(tag) {
            errors.push(format!(
                "invalid `tags` entry `{tag}` (expected lowercase ASCII [a-z0-9_-])"
            ));
        } else if !seen_tags.insert(tag.as_str()) {
            errors.push(format!("duplicate tag `{tag}` in pack"));
        }
    }
    if pack.rules.is_empty() && pack.adrs.is_empty() && pack.critic_packs.is_empty() {
        errors.push("rule pack must contain at least one rule, ADR, or critic_pack".to_string());
    }
    if pack.rules.len() > MAX_RULE_PACK_RULES {
        errors.push(format!(
            "rule pack has {} rules (max {MAX_RULE_PACK_RULES})",
            pack.rules.len()
        ));
    }
    if pack.adrs.len() > MAX_RULE_PACK_ADRS {
        errors.push(format!(
            "rule pack has {} ADRs (max {MAX_RULE_PACK_ADRS})",
            pack.adrs.len()
        ));
    }
    if pack.critic_packs.len() > MAX_RULE_PACK_CRITIC_PACKS {
        errors.push(format!(
            "rule pack has {} critic_packs (max {MAX_RULE_PACK_CRITIC_PACKS})",
            pack.critic_packs.len()
        ));
    }

    validate_bundled_critic_packs(pack, &mut errors);

    let canonical_digest = match canonical_pack_digest(pack) {
        Ok(d) => d,
        Err(msg) => {
            errors.push(format!("CANONICAL_DIGEST_FAILED: {msg}"));
            String::new()
        }
    };

    let (signature_present, signature_verified, verified_signer_id) = verify_pack_signature_state(
        pack,
        &canonical_digest,
        maintainers_opt,
        require_signature,
        now_iso,
        &mut errors,
    );

    let mut seen_rules = HashSet::with_capacity(pack.rules.len());
    let mut rule_results = Vec::with_capacity(pack.rules.len());
    for rule in &pack.rules {
        if !seen_rules.insert(rule.id.to_ascii_lowercase()) {
            errors.push(format!(
                "duplicate rule id `{}` in pack (case-insensitive)",
                rule.id
            ));
        }
        let summary = evaluate_single_pack_rule(rule);
        if !summary.ok {
            errors.extend(summary.errors.iter().cloned());
        }
        rule_results.push(summary);
    }

    let mut seen_adrs = HashSet::with_capacity(pack.adrs.len());
    let mut adr_reports = Vec::with_capacity(pack.adrs.len());
    for adr in &pack.adrs {
        if !is_valid_adr_uid(&adr.uid) {
            errors.push(format!("invalid ADR uid `{}` in pack", adr.uid));
        }
        if !seen_adrs.insert(adr.uid.to_ascii_lowercase()) {
            errors.push(format!(
                "duplicate ADR uid `{}` in pack (case-insensitive)",
                adr.uid
            ));
        }
        if !is_safe_leaf_filename(&adr.filename, &["md"]) {
            errors.push(format!("unsafe ADR filename `{}`", adr.filename));
        }
        let rep = lint_adr_markdown(&adr.markdown, &adr.filename);
        if rep.uid.as_deref() != Some(adr.uid.as_str()) {
            errors.push(format!(
                "ADR `{}` frontmatter uid != manifest uid `{}`",
                adr.filename, adr.uid
            ));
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
        ok: errors.is_empty(),
        schema_version: pack.schema_version.clone(),
        pack_id: pack.pack_id.clone(),
        version: pack.version.clone(),
        canonical_digest,
        signature_present,
        signature_verified,
        verified_signer_id,
        rules_checked: pack.rules.len(),
        adrs_checked: pack.adrs.len(),
        critic_packs_checked: pack.critic_packs.len(),
        rule_results,
        adr_reports,
        errors,
    }
}
