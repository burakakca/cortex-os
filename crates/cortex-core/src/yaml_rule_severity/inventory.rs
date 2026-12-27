//! Unified read-only `.cortex/rules/**/*.{yml,yaml}` inventory scanner shared across
//! `adr site`, `adr health`, and `cortex-admin` with `O_NOFOLLOW`, EUID, depth/cap,
//! fail-closed `H12`/`H8` visibility, `enforces:`, and `policy.lock.json` severity overrides.

#![forbid(unsafe_code)]

use super::enforces::{
    RuleEnforcementTier, classify_rule_enforcement_tier, effective_rule_severity_with_lock,
    parse_rule_enforces_field, resolve_rule_enforces,
};
use super::{INVALID_YAML_RULE_SEVERITY, effective_yaml_rule_severity};
use crate::adr_health::is_os_sandbox_eperm_io;
use crate::policy_ratchet::PolicyLockfile;
use serde::Deserialize;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Maximum single YAML rule file size read by the shared inventory scanner (`256 KiB`).
pub const MAX_RULE_INVENTORY_FILE_BYTES: usize = 256 * 1024;
/// Maximum subdirectory recursion depth under `.cortex/rules/`.
pub const MAX_RULE_INVENTORY_WALK_DEPTH: usize = 8;
/// Maximum YAML rule files scanned under `.cortex/rules/`.
pub const MAX_RULE_INVENTORY_FILES_CAP: usize = 512;

/// Normalized read-only rule entry extracted from `.cortex/rules/**`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRuleItem {
    pub id: String,
    pub kind: String,
    pub severity: String,
    pub source_path: String,
    pub summary: String,
    pub enforces: Vec<String>,
    pub enforcement_tier: RuleEnforcementTier,
}

/// Typed failure modes preserving caller-specific exit codes and sandbox degradation contracts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleInventoryError {
    Tamper(String),
    LimitExceeded(String),
    SandboxRestricted,
    Io(String),
}

impl std::fmt::Display for RuleInventoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tamper(msg) | Self::LimitExceeded(msg) | Self::Io(msg) => f.write_str(msg),
            Self::SandboxRestricted => f.write_str("OS sandbox denied access to `.cortex/rules`"),
        }
    }
}

fn is_egress_visible_sensitivity(s: &str) -> bool {
    s.eq_ignore_ascii_case("public") || s.eq_ignore_ascii_case("shareable")
}

fn is_egress_visible_epistemic(e: &str) -> bool {
    e.eq_ignore_ascii_case("HUMAN_VERIFIED") || e.eq_ignore_ascii_case("CONSTITUTIONAL")
}

fn yaml_str_field_opt<'a>(map: &'a serde_yaml::Mapping, key: &str) -> Result<Option<&'a str>, ()> {
    match map.get(serde_yaml::Value::String(key.to_string())) {
        None | Some(serde_yaml::Value::Null) => Ok(None),
        Some(serde_yaml::Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then_some(trimmed))
        }
        Some(_) => Err(()),
    }
}

/// Strict visibility-field reader for `sensitivity`, `epistemic_status`, and `status`:
/// genuinely omitted keys return `Ok(None)` (allowing wrapper inheritance), whereas explicit
/// `null`, empty/whitespace strings, or non-string YAML values fail closed with `Err(())`.
fn yaml_visibility_field_opt<'a>(
    map: &'a serde_yaml::Mapping,
    key: &str,
) -> Result<Option<&'a str>, ()> {
    let Some(val) = map.get(serde_yaml::Value::String(key.to_string())) else {
        return Ok(None);
    };
    let Some(s) = val.as_str() else {
        return Err(());
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        Err(())
    } else {
        Ok(Some(trimmed))
    }
}

/// Resolve a mapping's own epistemic visibility field fail-closed: when both `epistemic_status`
/// and `status` are present on the same mapping, both must satisfy `is_egress_visible_epistemic`.
fn resolve_own_epistemic_visible(map: &serde_yaml::Mapping) -> Result<Option<&str>, ()> {
    let own_ep = yaml_visibility_field_opt(map, "epistemic_status")?;
    let own_status = yaml_visibility_field_opt(map, "status")?;
    match (own_ep, own_status) {
        (Some(ep), Some(st)) => {
            if is_egress_visible_epistemic(ep) && is_egress_visible_epistemic(st) {
                Ok(Some(ep))
            } else {
                Err(())
            }
        }
        (Some(ep), None) => Ok(Some(ep)),
        (None, Some(st)) => Ok(Some(st)),
        (None, None) => Ok(None),
    }
}

fn mapping_egress_allowed(
    map: &serde_yaml::Mapping,
    inherited_sens: Option<&str>,
    inherited_epistemic: Option<&str>,
) -> bool {
    let Ok(own_sens) = yaml_visibility_field_opt(map, "sensitivity") else {
        return false;
    };
    let Ok(own_ep) = resolve_own_epistemic_visible(map) else {
        return false;
    };
    let eff_sens = own_sens.or(inherited_sens);
    let eff_ep = own_ep.or(inherited_epistemic);
    eff_sens.is_some_and(is_egress_visible_sensitivity)
        && eff_ep.is_some_and(is_egress_visible_epistemic)
}

struct RuleInheritCtx<'a> {
    strictly_local: bool,
    inherited_sens: Option<&'a str>,
    inherited_epistemic: Option<&'a str>,
    inherited_enforces: Option<&'a [String]>,
    policy_lock: Option<&'a PolicyLockfile>,
    rel_path: &'a str,
}

fn is_valid_ast_grep_yaml_severity(sev: &str) -> bool {
    matches!(sev, "error" | "warning" | "info" | "hint" | "off")
}

fn push_inventory_rule_mapping(
    map: &serde_yaml::Mapping,
    ctx: &RuleInheritCtx<'_>,
    out: &mut Vec<WorkspaceRuleItem>,
) {
    if !ctx.strictly_local
        && !mapping_egress_allowed(map, ctx.inherited_sens, ctx.inherited_epistemic)
    {
        return;
    }
    let Ok(Some(id)) = yaml_str_field_opt(map, "id") else {
        return;
    };
    let Ok(enforces) = resolve_rule_enforces(map, ctx.inherited_enforces, ctx.rel_path) else {
        return;
    };
    let base_sev = effective_yaml_rule_severity(map);
    let is_scip = crate::yaml_rule_severity::is_scip_path_assertion_mapping(map);
    if !is_scip && !is_valid_ast_grep_yaml_severity(&base_sev) {
        return;
    }
    let effective_sev = effective_rule_severity_with_lock(&base_sev, id, ctx.policy_lock);
    if effective_sev == INVALID_YAML_RULE_SEVERITY {
        return;
    }
    let kind = yaml_str_field_opt(map, "type")
        .ok()
        .flatten()
        .unwrap_or("ast_grep")
        .to_string();
    let summary = yaml_str_field_opt(map, "message")
        .ok()
        .flatten()
        .or_else(|| yaml_str_field_opt(map, "description").ok().flatten())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("{kind} rule {id}"));
    let enforcement_tier = classify_rule_enforcement_tier(&effective_sev);
    out.push(WorkspaceRuleItem {
        id: id.to_string(),
        kind,
        severity: effective_sev,
        source_path: ctx.rel_path.to_string(),
        summary,
        enforces,
        enforcement_tier,
    });
}

fn collect_rule_paths_recursive(
    dir: &Path,
    expected_euid: u32,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), RuleInventoryError> {
    let entries = fs::read_dir(dir).map_err(|e| {
        if is_os_sandbox_eperm_io(&e) {
            RuleInventoryError::SandboxRestricted
        } else {
            RuleInventoryError::Io(format!("read_dir `{}`: {e}", dir.display()))
        }
    })?;
    let mut children = Vec::new();
    for entry in entries {
        children.push(
            entry
                .map_err(|e| RuleInventoryError::Io(format!("read_dir entry `{}`: {e}", dir.display())))?
                .path(),
        );
    }
    children.sort();

    for path in children {
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            if is_os_sandbox_eperm_io(&e) {
                RuleInventoryError::SandboxRestricted
            } else {
                RuleInventoryError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: lstat `{}`: {e}",
                    path.display()
                ))
            }
        })?;
        if meta.file_type().is_symlink() || meta.uid() != expected_euid {
            return Err(RuleInventoryError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: refusing symlink or foreign-owned rule path `{}`",
                path.display()
            )));
        }
        if meta.is_dir() {
            if depth >= MAX_RULE_INVENTORY_WALK_DEPTH {
                return Err(RuleInventoryError::LimitExceeded(format!(
                    "POLICY_TAMPER_DETECTED: `.cortex/rules` recursion depth exceeds {MAX_RULE_INVENTORY_WALK_DEPTH}"
                )));
            }
            collect_rule_paths_recursive(&path, expected_euid, depth + 1, out)?;
        } else if meta.file_type().is_file() {
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml") {
                if out.len() >= MAX_RULE_INVENTORY_FILES_CAP {
                    return Err(RuleInventoryError::LimitExceeded(format!(
                        "POLICY_TAMPER_DETECTED: `.cortex/rules` file count exceeds {MAX_RULE_INVENTORY_FILES_CAP}"
                    )));
                }
                out.push(path);
            }
        }
    }
    Ok(())
}

fn read_rule_file_nofollow_bounded(
    path: &Path,
    expected_euid: u32,
) -> Result<Option<String>, RuleInventoryError> {
    let mut f = match crate::fs_safe::open_read_nofollow(path) {
        Ok(file) => file,
        Err(e) if is_os_sandbox_eperm_io(&e) => return Err(RuleInventoryError::SandboxRestricted),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(RuleInventoryError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked rule file `{}`",
                path.display()
            )));
        }
        Err(_) => return Ok(None),
    };
    let meta = f
        .metadata()
        .map_err(|e| RuleInventoryError::Io(format!("fstat `{}`: {e}", path.display())))?;
    if !meta.file_type().is_file() || meta.uid() != expected_euid {
        return Err(RuleInventoryError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: refusing non-regular or foreign-owned rule file `{}`",
            path.display()
        )));
    }
    if meta.len() > MAX_RULE_INVENTORY_FILE_BYTES as u64 {
        return Ok(None);
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_RULE_INVENTORY_FILE_BYTES) + 1);
    if (&mut f)
        .take((MAX_RULE_INVENTORY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_RULE_INVENTORY_FILE_BYTES
    {
        return Ok(None);
    }
    Ok(String::from_utf8(buf).ok())
}

/// Scan `.cortex/rules/**/*.{yml,yaml}` strictly read-only with `O_NOFOLLOW`, EUID verification,
/// depth/file/byte caps, fail-closed `H12`/`H8` visibility filtering, wrapper-inherited
/// `enforces:`, and `policy.lock.json` `rule_severities` tightening overrides.
pub fn scan_workspace_rule_inventory_nofollow(
    ws: &Path,
    expected_euid: u32,
    strictly_local: bool,
    policy_lock: Option<&PolicyLockfile>,
) -> Result<Vec<WorkspaceRuleItem>, RuleInventoryError> {
    let mut cur = ws.to_path_buf();
    for seg in [".cortex", "rules"] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) if is_os_sandbox_eperm_io(&e) => {
                return Err(RuleInventoryError::SandboxRestricted);
            }
            Err(e) => {
                return Err(RuleInventoryError::Io(format!(
                    "failed inspecting `{}`: {e}",
                    cur.display()
                )));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != expected_euid {
                    return Err(RuleInventoryError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: refusing symlink/non-dir/foreign-owned `{}`",
                        cur.display()
                    )));
                }
            }
        }
    }

    let mut paths = Vec::new();
    collect_rule_paths_recursive(&cur, expected_euid, 0, &mut paths)?;
    paths.sort();

    let mut items = Vec::new();
    for path in paths {
        let Some(raw) = read_rule_file_nofollow_bounded(&path, expected_euid)? else {
            continue;
        };
        let rel = path
            .strip_prefix(ws)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        for doc in serde_yaml::Deserializer::from_str(&raw) {
            let Ok(val) = serde_yaml::Value::deserialize(doc) else {
                continue;
            };
            let Some(map) = val.as_mapping() else {
                continue;
            };
            if super::enforces::is_hybrid_rules_wrapper_mapping(map) {
                continue;
            }
            if let Some(rules_val) = map.get(serde_yaml::Value::String("rules".to_string()))
                && !rules_val.is_null()
            {
                let Some(seq) = rules_val.as_sequence() else {
                    continue;
                };
                let Ok(wrapper_enforces) = parse_rule_enforces_field(map, &rel) else {
                    continue;
                };
                let (doc_sens, doc_ep) = if strictly_local {
                    (None, None)
                } else {
                    let Ok(s_opt) = yaml_visibility_field_opt(map, "sensitivity") else {
                        continue;
                    };
                    let Ok(ep_opt) = resolve_own_epistemic_visible(map) else {
                        continue;
                    };
                    if s_opt.is_some_and(|s| !is_egress_visible_sensitivity(s)) {
                        continue;
                    }
                    if ep_opt.is_some_and(|e| !is_egress_visible_epistemic(e)) {
                        continue;
                    }
                    (s_opt, ep_opt)
                };
                let ctx = RuleInheritCtx {
                    strictly_local,
                    inherited_sens: doc_sens,
                    inherited_epistemic: doc_ep,
                    inherited_enforces: wrapper_enforces.as_deref(),
                    policy_lock,
                    rel_path: &rel,
                };
                for item in seq {
                    if let Some(m) = item.as_mapping() {
                        push_inventory_rule_mapping(m, &ctx, &mut items);
                    }
                }
            } else {
                let ctx = RuleInheritCtx {
                    strictly_local,
                    inherited_sens: None,
                    inherited_epistemic: None,
                    inherited_enforces: None,
                    policy_lock,
                    rel_path: &rel,
                };
                push_inventory_rule_mapping(map, &ctx, &mut items);
            }
        }
    }
    Ok(items)
}

/// Convenience wrapper over [`scan_workspace_rule_inventory_nofollow`] using the current process EUID.
pub fn scan_workspace_rule_inventory_nofollow_current_euid(
    ws: &Path,
    strictly_local: bool,
    policy_lock: Option<&PolicyLockfile>,
) -> Result<Vec<WorkspaceRuleItem>, RuleInventoryError> {
    scan_workspace_rule_inventory_nofollow(
        ws,
        cortex_sys::uid::current_euid(),
        strictly_local,
        policy_lock,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_ratchet::{POLICY_LOCK_SCHEMA_VERSION, PolicyControls};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir(PathBuf);
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "cx_rule_inventory_{prefix}_{}_{}",
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn test_lock_with_severities(rule_severities: BTreeMap<String, String>) -> PolicyLockfile {
        let controls = PolicyControls {
            rule_severities,
            ..PolicyControls::default()
        };
        PolicyLockfile {
            schema_version: POLICY_LOCK_SCHEMA_VERSION.to_string(),
            effective_controls: controls,
            hierarchy: Vec::new(),
            constitution_blake3: None,
            rules_blake3: BTreeMap::new(),
            maintainers_blake3: None,
            packs_blake3: BTreeMap::new(),
            parent_controls_floor: None,
            lock_blake3: String::new(),
        }
    }

    #[test]
    fn inventory_rejects_scip_only_severities_on_tier1_ast_rules_and_accepts_valid_ast_and_scip() {
        let tmp = TempDir::new("ast-vs-scip-sev");
        let rules_dir = tmp.0.join(".cortex/rules");
        fs::create_dir_all(&rules_dir).expect("create rules dir");

        fs::write(
            rules_dir.join("tier1-invalid-sevs.yml"),
            r#"
sensitivity: public
epistemic_status: HUMAN_VERIFIED
rules:
  - id: AST-BLOCK
    language: Rust
    severity: block
    enforces: [ADR-0001]
    rule:
      pattern: a()
  - id: AST-CRITICAL
    language: Rust
    severity: critical
    enforces: [ADR-0001]
    rule:
      pattern: b()
  - id: AST-HIGH
    language: Rust
    severity: high
    enforces: [ADR-0001]
    rule:
      pattern: c()
  - id: AST-DENY
    language: Rust
    severity: deny
    enforces: [ADR-0001]
    rule:
      pattern: d()
  - id: AST-WARN
    language: Rust
    severity: warn
    enforces: [ADR-0001]
    rule:
      pattern: e()
  - id: AST-NOTE
    language: Rust
    severity: note
    enforces: [ADR-0001]
    rule:
      pattern: f()
  - id: AST-NONE
    language: Rust
    severity: none
    enforces: [ADR-0001]
    rule:
      pattern: g()
  - id: AST-DISABLED
    language: Rust
    severity: disabled
    enforces: [ADR-0001]
    rule:
      pattern: h()
"#,
        )
        .expect("write invalid ast rules");

        fs::write(
            rules_dir.join("tier1-valid-sevs.yml"),
            r#"
sensitivity: public
epistemic_status: HUMAN_VERIFIED
rules:
  - id: AST-ERROR
    language: Rust
    severity: error
    enforces: [ADR-0002]
    rule:
      pattern: e1()
  - id: AST-WARNING
    language: Rust
    severity: warning
    enforces: [ADR-0002]
    rule:
      pattern: e2()
  - id: AST-WARNING-LOCKED
    language: Rust
    severity: warning
    enforces: [ADR-0002]
    rule:
      pattern: e3()
  - id: AST-INFO
    language: Rust
    severity: info
    enforces: [ADR-0002]
    rule:
      pattern: e4()
  - id: AST-HINT
    language: Rust
    severity: hint
    enforces: [ADR-0002]
    rule:
      pattern: e5()
  - id: AST-OFF
    language: Rust
    severity: off
    enforces: [ADR-0002]
    rule:
      pattern: e6()
  - id: AST-OMITTED
    language: Rust
    enforces: [ADR-0002]
    rule:
      pattern: e7()
  - id: AST-NULL
    language: Rust
    severity: null
    enforces: [ADR-0002]
    rule:
      pattern: e8()
"#,
        )
        .expect("write valid ast rules");

        fs::write(
            rules_dir.join("tier2-scip-sevs.yml"),
            r#"
sensitivity: public
epistemic_status: HUMAN_VERIFIED
rules:
  - id: SCIP-BLOCK
    type: scip_path_assertion
    severity: block
    enforces: [ADR-0003]
  - id: SCIP-CRITICAL
    type: scip_path_assertion
    severity: critical
    enforces: [ADR-0003]
  - id: SCIP-HIGH
    type: scip_path_assertion
    severity: high
    enforces: [ADR-0003]
  - id: SCIP-DENY
    type: scip_path_assertion
    severity: deny
    enforces: [ADR-0003]
  - id: SCIP-OMITTED
    type: scip_path_assertion
    enforces: [ADR-0003]
"#,
        )
        .expect("write scip rules");

        let lock = test_lock_with_severities(BTreeMap::from([
            ("AST-BLOCK".to_string(), "error".to_string()),
            ("AST-WARNING-LOCKED".to_string(), "error".to_string()),
        ]));

        let items = scan_workspace_rule_inventory_nofollow_current_euid(&tmp.0, false, Some(&lock))
            .expect("scan inventory");
        let by_id: BTreeMap<&str, &WorkspaceRuleItem> =
            items.iter().map(|it| (it.id.as_str(), it)).collect();

        for rejected in [
            "AST-BLOCK",
            "AST-CRITICAL",
            "AST-HIGH",
            "AST-DENY",
            "AST-WARN",
            "AST-NOTE",
            "AST-NONE",
            "AST-DISABLED",
        ] {
            assert!(
                !by_id.contains_key(rejected),
                "Tier-1 AST rule `{rejected}` with SCIP-only severity must be rejected from inventory"
            );
        }

        assert_eq!(by_id["AST-ERROR"].severity, "error");
        assert_eq!(by_id["AST-ERROR"].enforcement_tier, RuleEnforcementTier::Blocking);
        assert_eq!(by_id["AST-WARNING"].severity, "warning");
        assert_eq!(by_id["AST-WARNING"].enforcement_tier, RuleEnforcementTier::Advisory);
        assert_eq!(by_id["AST-WARNING-LOCKED"].severity, "error");
        assert_eq!(
            by_id["AST-WARNING-LOCKED"].enforcement_tier,
            RuleEnforcementTier::Blocking
        );
        assert_eq!(by_id["AST-INFO"].severity, "info");
        assert_eq!(by_id["AST-INFO"].enforcement_tier, RuleEnforcementTier::Advisory);
        assert_eq!(by_id["AST-HINT"].severity, "hint");
        assert_eq!(by_id["AST-HINT"].enforcement_tier, RuleEnforcementTier::Advisory);
        assert_eq!(by_id["AST-OFF"].severity, "off");
        assert_eq!(by_id["AST-OFF"].enforcement_tier, RuleEnforcementTier::Off);
        assert_eq!(by_id["AST-OMITTED"].severity, "hint");
        assert_eq!(by_id["AST-OMITTED"].enforcement_tier, RuleEnforcementTier::Advisory);
        assert_eq!(by_id["AST-NULL"].severity, "hint");
        assert_eq!(by_id["AST-NULL"].enforcement_tier, RuleEnforcementTier::Advisory);

        for scip_id in [
            "SCIP-BLOCK",
            "SCIP-CRITICAL",
            "SCIP-HIGH",
            "SCIP-DENY",
            "SCIP-OMITTED",
        ] {
            let item = by_id
                .get(scip_id)
                .unwrap_or_else(|| panic!("Tier-2 SCIP rule `{scip_id}` must be accepted"));
            assert_eq!(
                item.enforcement_tier,
                RuleEnforcementTier::Blocking,
                "Tier-2 SCIP rule `{scip_id}` must be Blocking"
            );
        }
    }
}
