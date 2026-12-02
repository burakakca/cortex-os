//! Pure-buffer YAML-AST + canonical step-pinned structural CI-gate validator for
//! `.github/workflows/cortex-ci.yml` (`ADR-0018` §3).
//!
//! Permits legitimate operational customization (`name`, `on.push.branches`, `concurrency`,
//! `env.NODE_OPTIONS`, `runs-on`, `timeout-minutes`, `tier2-scip-deep-gate`) while pinning the
//! critical `jobs.tier1-ast-gate` security steps (`git_endpoints`, `--base` tamper-lock, and
//! isolated offline Tier-1 Docker AST gate) strictly to the binary's canonical bodies so shell
//! overrides, `echo`/comment spoofs, `needs:`/`if:`/`continue-on-error:` bypasses, `container:`
//! shims, `$GITHUB_PATH` pre-step injections, and trigger/permission weakenings all fail closed.

#![forbid(unsafe_code)]

use crate::doctor::sandbox_profiles::strip_shell_comments;
use crate::upgrade::catalog::CANONICAL_CORTEX_CI_YML;
use serde_yaml::{Mapping, Value as YamlValue};
use std::sync::OnceLock;

/// Exact whitespace-normalized noop-label filter expression permitted on `jobs.tier1-ast-gate.if`.
const CANONICAL_NOOP_LABEL_JOB_IF: &str = "github.event_name != 'pull_request' || (github.event.action != 'labeled' && github.event.action != 'unlabeled') || startsWith(github.event.label.name, 'cortex:')";

struct CanonicalTier1Steps {
    endpoints_run: String,
    tamper_run: String,
    tamper_policy_expr: String,
    tier1_run: String,
    tier1_policy_expr: String,
    tier1_suppression_expr: String,
}

fn canonical_tier1_steps() -> &'static CanonicalTier1Steps {
    static CACHE: OnceLock<CanonicalTier1Steps> = OnceLock::new();
    CACHE.get_or_init(|| {
        let doc: YamlValue =
            serde_yaml::from_str(CANONICAL_CORTEX_CI_YML).expect("canonical cortex-ci.yml YAML");
        let root = doc.as_mapping().expect("canonical root mapping");
        let jobs = yaml_get_key(root, "jobs")
            .and_then(YamlValue::as_mapping)
            .expect("canonical jobs");
        let tier1 = yaml_get_key(jobs, "tier1-ast-gate")
            .and_then(YamlValue::as_mapping)
            .expect("canonical tier1-ast-gate");
        let steps = yaml_get_key(tier1, "steps")
            .and_then(YamlValue::as_sequence)
            .expect("canonical steps");

        let step_str = |idx: usize, key: &str| -> String {
            let m = steps[idx].as_mapping().expect("step mapping");
            yaml_get_key(m, key)
                .and_then(YamlValue::as_str)
                .expect("step str")
                .to_string()
        };
        let step_env = |idx: usize, key: &str| -> String {
            let m = steps[idx].as_mapping().expect("step mapping");
            let env = yaml_get_key(m, "env")
                .and_then(YamlValue::as_mapping)
                .expect("step env");
            normalize_ws(
                yaml_get_key(env, key)
                    .and_then(YamlValue::as_str)
                    .expect("step env str"),
            )
        };

        CanonicalTier1Steps {
            endpoints_run: strip_shell_comments(&step_str(1, "run")),
            tamper_run: strip_shell_comments(&step_str(2, "run")),
            tamper_policy_expr: step_env(2, "HAS_POLICY_APPROVAL"),
            tier1_run: strip_shell_comments(&step_str(3, "run")),
            tier1_policy_expr: step_env(3, "HAS_POLICY_APPROVAL"),
            tier1_suppression_expr: step_env(3, "HAS_SUPPRESSION_APPROVAL"),
        }
    })
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn yaml_get_key<'a>(map: &'a Mapping, name: &str) -> Option<&'a YamlValue> {
    map.get(YamlValue::String(name.to_string())).or_else(|| {
        // YAML 1.1 parsers may parse unquoted `on:` as boolean `true`.
        if name == "on" {
            map.get(YamlValue::Bool(true))
        } else {
            None
        }
    })
}

fn validate_pull_request_trigger(on_val: &YamlValue) -> Result<(), String> {
    let pr_val = match on_val {
        YamlValue::String(s) if s.trim() == "pull_request" => return Ok(()),
        YamlValue::Sequence(seq)
            if seq
                .iter()
                .any(|v| v.as_str().is_some_and(|s| s.trim() == "pull_request")) =>
        {
            return Ok(());
        }
        YamlValue::Mapping(m) => yaml_get_key(m, "pull_request"),
        _ => None,
    };
    let Some(pr) = pr_val else {
        return Err(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml must retain `on.pull_request` trigger"
                .to_string(),
        );
    };
    if pr.is_null() {
        return Ok(());
    }
    let Some(pr_map) = pr.as_mapping() else {
        return Err(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml `on.pull_request` must be a mapping or null"
                .to_string(),
        );
    };
    // Forbid path/branch-ignore filters that silently skip PRs.
    for forbidden in ["paths", "paths-ignore", "branches-ignore"] {
        if yaml_get_key(pr_map, forbidden).is_some() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: cortex-ci.yml `on.pull_request` forbids `{forbidden}` filtering"
            ));
        }
    }
    if let Some(types_val) = yaml_get_key(pr_map, "types") {
        let Some(types_seq) = types_val.as_sequence() else {
            return Err(
                "POLICY_TAMPER_DETECTED: cortex-ci.yml `on.pull_request.types` must be a non-empty sequence"
                    .to_string(),
            );
        };
        let types: Vec<&str> = types_seq.iter().filter_map(YamlValue::as_str).collect();
        for required in ["opened", "synchronize", "reopened"] {
            if !types.contains(&required) {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: cortex-ci.yml `on.pull_request.types` must include `{required}`"
                ));
            }
        }
    }
    Ok(())
}

fn validate_tier1_job_permissions(tier1: &Mapping) -> Result<(), String> {
    let Some(job_perms) = yaml_get_key(tier1, "permissions") else {
        return Ok(());
    };
    let Some(pmap) = job_perms.as_mapping() else {
        return Err(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml `jobs.tier1-ast-gate.permissions` must be an explicit least-privilege mapping"
                .to_string(),
        );
    };
    for (k, v) in pmap {
        let Some(scope) = k.as_str() else {
            return Err(
                "POLICY_TAMPER_DETECTED: cortex-ci.yml `jobs.tier1-ast-gate.permissions` keys must be strings"
                    .to_string(),
            );
        };
        let Some(level) = v.as_str().map(str::trim) else {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: cortex-ci.yml `jobs.tier1-ast-gate.permissions.{scope}` must be a string"
            ));
        };
        let allowed = match scope {
            "contents" | "packages" | "pull-requests" => matches!(level, "read" | "none"),
            "security-events" => matches!(level, "write" | "read" | "none"),
            _ => level == "none",
        };
        if !allowed {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: cortex-ci.yml `jobs.tier1-ast-gate` forbids permission `{scope}: {level}`"
            ));
        }
    }
    Ok(())
}

fn validate_pinned_checkout_step(step: &Mapping) -> Result<(), String> {
    if yaml_get_key(step, "if").is_some()
        || yaml_get_key(step, "continue-on-error").is_some()
        || yaml_get_key(step, "run").is_some()
    {
        return Err(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml step 0 must be an unconditional pinned `actions/checkout` step"
                .to_string(),
        );
    }
    let uses = yaml_get_key(step, "uses")
        .and_then(YamlValue::as_str)
        .unwrap_or("")
        .trim();
    let Some(sha) = uses.strip_prefix("actions/checkout@") else {
        return Err(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml step 0 must use pinned `actions/checkout@<40-hex-sha>`"
                .to_string(),
        );
    };
    if sha.len() != 40 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml `actions/checkout` must be pinned to a full 40-hex commit SHA"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_canonical_bash_step(
    step: &Mapping,
    label: &str,
    expected_stripped_run: &str,
    required_id: Option<&str>,
    required_env_exact: &[(&str, &str)],
) -> Result<(), String> {
    if yaml_get_key(step, "if").is_some() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml `{label}` step forbids `if:`"
        ));
    }
    if yaml_get_key(step, "continue-on-error").is_some() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml `{label}` step forbids `continue-on-error:`"
        ));
    }
    if yaml_get_key(step, "uses").is_some() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml `{label}` step cannot substitute `uses:`"
        ));
    }
    if let Some(id_expected) = required_id
        && yaml_get_key(step, "id").and_then(YamlValue::as_str) != Some(id_expected)
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml `{label}` step must set `id: {id_expected}`"
        ));
    }
    let shell = yaml_get_key(step, "shell")
        .and_then(YamlValue::as_str)
        .map(str::trim);
    if shell != Some("bash") {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml `{label}` step must explicitly set `shell: bash`"
        ));
    }
    let raw_run = yaml_get_key(step, "run")
        .and_then(YamlValue::as_str)
        .ok_or_else(|| {
            format!("POLICY_TAMPER_DETECTED: cortex-ci.yml `{label}` step missing `run:` script")
        })?;
    if strip_shell_comments(raw_run) != expected_stripped_run {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml `{label}` step `run:` body deviates from canonical security gate"
        ));
    }
    if required_env_exact.is_empty() {
        if yaml_get_key(step, "env").is_some() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: cortex-ci.yml `{label}` step forbids custom `env:` overrides"
            ));
        }
    } else {
        let env_map = yaml_get_key(step, "env")
            .and_then(YamlValue::as_mapping)
            .ok_or_else(|| {
                format!("POLICY_TAMPER_DETECTED: cortex-ci.yml `{label}` step missing `env:`")
            })?;
        for k in env_map.keys() {
            let ks = k.as_str().unwrap_or("");
            let allowed_key = required_env_exact.iter().any(|(rk, _)| *rk == ks)
                || (label == "tier1-docker-gate" && ks == "GHCR_TOKEN");
            if !allowed_key {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: cortex-ci.yml `{label}` step forbids unexpected `env.{ks}`"
                ));
            }
        }
        for &(k, expected_expr) in required_env_exact {
            let actual = yaml_get_key(env_map, k)
                .and_then(YamlValue::as_str)
                .map(normalize_ws)
                .unwrap_or_default();
            if actual != expected_expr {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: cortex-ci.yml `{label}` step `env.{k}` must match canonical dynamic expression"
                ));
            }
        }
    }
    Ok(())
}

fn validate_no_dangerous_env_keys(scope_map: &Mapping, label: &str) -> Result<(), String> {
    let Some(env_map) = yaml_get_key(scope_map, "env").and_then(YamlValue::as_mapping) else {
        return Ok(());
    };
    for k in env_map.keys() {
        let ks = k.as_str().unwrap_or("");
        if matches!(
            ks.to_ascii_uppercase().as_str(),
            "PATH"
                | "BASH_ENV"
                | "ENV"
                | "SHELLOPTS"
                | "BASHOPTS"
                | "LD_PRELOAD"
                | "LD_LIBRARY_PATH"
                | "DYLD_INSERT_LIBRARIES"
                | "DOCKER_HOST"
                | "GIT_EXEC_PATH"
                | "GIT_TEMPLATE_DIR"
                | "GIT_CONFIG_PARAMETERS"
                | "GIT_CONFIG_COUNT"
                | "HAS_POLICY_APPROVAL"
                | "HAS_SUPPRESSION_APPROVAL"
        ) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: cortex-ci.yml `{label}.env` forbids dangerous override `{ks}`"
            ));
        }
    }
    Ok(())
}

/// Pure-buffer YAML-AST + canonical-step-pinned structural CI-gate validator for
/// `.github/workflows/cortex-ci.yml` (`ADR-0018` §3).
pub fn validate_cortex_ci_workflow_yaml_str(raw: &str) -> Result<(), String> {
    let doc: YamlValue = serde_yaml::from_str(raw).map_err(|e| {
        format!("POLICY_TAMPER_DETECTED: invalid .github/workflows/cortex-ci.yml YAML: {e}")
    })?;
    let root = doc.as_mapping().ok_or_else(|| {
        "POLICY_TAMPER_DETECTED: .github/workflows/cortex-ci.yml root must be a YAML mapping"
            .to_string()
    })?;

    // 1. `on.pull_request` trigger MUST remain active and unfiltered.
    let on_val = yaml_get_key(root, "on").ok_or_else(|| {
        "POLICY_TAMPER_DETECTED: cortex-ci.yml missing `on` trigger block".to_string()
    })?;
    validate_pull_request_trigger(on_val)?;

    // 2. Top-level `permissions: {}` empty mapping MUST be present; top-level `defaults` forbidden.
    let top_perms = yaml_get_key(root, "permissions")
        .and_then(YamlValue::as_mapping)
        .ok_or_else(|| {
            "POLICY_TAMPER_DETECTED: cortex-ci.yml must set top-level `permissions: {}`".to_string()
        })?;
    if !top_perms.is_empty() {
        return Err(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml top-level `permissions` must be empty `{}`"
                .to_string(),
        );
    }
    if yaml_get_key(root, "defaults").is_some() {
        return Err(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml forbids top-level `defaults` overrides"
                .to_string(),
        );
    }
    validate_no_dangerous_env_keys(root, "workflow")?;

    // 3. `jobs.tier1-ast-gate` MUST exist and forbid bypass/shim directives.
    let jobs = yaml_get_key(root, "jobs")
        .and_then(YamlValue::as_mapping)
        .ok_or_else(|| "POLICY_TAMPER_DETECTED: cortex-ci.yml missing `jobs` mapping".to_string())?;
    let tier1 = yaml_get_key(jobs, "tier1-ast-gate")
        .and_then(YamlValue::as_mapping)
        .ok_or_else(|| {
            "POLICY_TAMPER_DETECTED: cortex-ci.yml missing required `jobs.tier1-ast-gate` job"
                .to_string()
        })?;
    for forbidden_job_key in ["needs", "container", "services", "defaults", "continue-on-error"] {
        if yaml_get_key(tier1, forbidden_job_key).is_some() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: cortex-ci.yml `jobs.tier1-ast-gate` forbids `{forbidden_job_key}:`"
            ));
        }
    }
    if let Some(job_if) = yaml_get_key(tier1, "if") {
        let Some(if_str) = job_if.as_str() else {
            return Err(
                "POLICY_TAMPER_DETECTED: cortex-ci.yml `jobs.tier1-ast-gate.if` must be absent or canonical noop-label filter"
                    .to_string(),
            );
        };
        if normalize_ws(if_str) != CANONICAL_NOOP_LABEL_JOB_IF {
            return Err(
                "POLICY_TAMPER_DETECTED: cortex-ci.yml `jobs.tier1-ast-gate.if` must be absent or exact canonical noop-label filter"
                    .to_string(),
            );
        }
    }
    validate_tier1_job_permissions(tier1)?;
    validate_no_dangerous_env_keys(tier1, "jobs.tier1-ast-gate")?;

    // 4. First four steps of `jobs.tier1-ast-gate` MUST be strictly pinned in order so no
    //    earlier step can inject `$GITHUB_PATH` shims before checkout -> endpoints -> tamper -> tier1.
    let steps = yaml_get_key(tier1, "steps")
        .and_then(YamlValue::as_sequence)
        .ok_or_else(|| {
            "POLICY_TAMPER_DETECTED: cortex-ci.yml `jobs.tier1-ast-gate` missing `steps` sequence"
                .to_string()
        })?;
    if steps.len() < 4 {
        return Err(
            "POLICY_TAMPER_DETECTED: cortex-ci.yml `jobs.tier1-ast-gate` must retain all 4 core security steps"
                .to_string(),
        );
    }
    let step_map = |idx: usize| -> Result<&Mapping, String> {
        steps[idx].as_mapping().ok_or_else(|| {
            format!("POLICY_TAMPER_DETECTED: cortex-ci.yml `jobs.tier1-ast-gate.steps[{idx}]` must be a mapping")
        })
    };
    let canon = canonical_tier1_steps();
    validate_pinned_checkout_step(step_map(0)?)?;
    validate_canonical_bash_step(
        step_map(1)?,
        "git_endpoints",
        &canon.endpoints_run,
        Some("git_endpoints"),
        &[],
    )?;
    validate_canonical_bash_step(
        step_map(2)?,
        "tamper-lock",
        &canon.tamper_run,
        None,
        &[("HAS_POLICY_APPROVAL", &canon.tamper_policy_expr)],
    )?;
    validate_canonical_bash_step(
        step_map(3)?,
        "tier1-docker-gate",
        &canon.tier1_run,
        None,
        &[
            ("HAS_POLICY_APPROVAL", &canon.tier1_policy_expr),
            ("HAS_SUPPRESSION_APPROVAL", &canon.tier1_suppression_expr),
        ],
    )?;

    Ok(())
}
