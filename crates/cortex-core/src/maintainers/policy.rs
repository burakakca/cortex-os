//! Deterministic glob overlap/containment and approval/veto policy evaluation (`ADR-0004`).

#![forbid(unsafe_code)]

use super::types::{
    DecisionScopeTarget, EffectiveApprovalPolicy, GovernanceVerdict, MaintainersRegistry,
    UNSATISFIABLE_QUORUM,
};
use std::collections::{BTreeSet, VecDeque};

// ============================================================================
// Deterministic Glob Overlap (Symmetric) & Scope Containment (Asymmetric)
// ============================================================================

pub(crate) fn normalize_glob_segments(raw: &str) -> Option<Vec<&str>> {
    if raw.bytes().any(|b| b == 0) || raw.chars().any(char::is_control) || raw.contains('\\') {
        return None;
    }
    let mut trimmed = raw.trim();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    trimmed = trimmed.trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        if seg == "**" && segs.last().copied() == Some("**") {
            continue;
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        None
    } else {
        Some(segs)
    }
}

/// Returns `true` if a non-blank scope glob is malformed per `normalize_glob_segments`
/// (e.g., `..`, `.`, `./`, backslashes, control chars, or empty after normalization).
pub fn is_malformed_scope_glob(raw: &str) -> bool {
    normalize_glob_segments(raw).is_none()
}

fn is_global_glob(raw: &str) -> bool {
    normalize_glob_segments(raw).is_some_and(|segs| segs.len() == 1 && segs[0] == "**")
}

pub(crate) fn is_global_scope_list(scopes: &[String]) -> bool {
    scopes.is_empty() || scopes.iter().any(|s| is_global_glob(s))
}

/// Exact symmetric DP checking whether two single-segment glob patterns (`*`, `?`, literals)
/// can match at least one common non-empty path segment (ASCII case-insensitive, matching `critic.rs`).
fn segment_patterns_overlap(a: &str, b: &str) -> bool {
    let ca: Vec<char> = a.chars().collect();
    let cb: Vec<char> = b.chars().collect();
    let la = ca.len();
    let lb = cb.len();
    if la == 0 || lb == 0 {
        return false;
    }
    if la.saturating_mul(lb) > 4096 {
        return true; // fail closed for policy overlap on pathological inputs
    }
    let stride_j = lb + 1;
    let total_states = (la + 1) * stride_j * 2;
    let mut visited = vec![false; total_states];
    let idx = |i: usize, j: usize, ne: usize| ((i * stride_j) + j) * 2 + ne;

    let mut q = VecDeque::new();
    visited[idx(0, 0, 0)] = true;
    q.push_back((0usize, 0usize, 0usize));

    while let Some((i, j, ne)) = q.pop_front() {
        if i == la && j == lb && ne == 1 {
            return true;
        }
        let mut push = |ni: usize, nj: usize, nne: usize| {
            let k = idx(ni, nj, nne);
            if !visited[k] {
                visited[k] = true;
                q.push_back((ni, nj, nne));
            }
        };
        if i < la && ca[i] == '*' {
            push(i + 1, j, ne);
            if j < lb && cb[j] == '*' {
                if ne == 0 {
                    push(i, j, 1);
                }
            } else if j < lb {
                push(i, j + 1, 1);
            }
        }
        if j < lb && cb[j] == '*' {
            push(i, j + 1, ne);
            if i < la && ca[i] != '*' {
                push(i + 1, j, 1);
            }
        }
        if i < la
            && j < lb
            && ca[i] != '*'
            && cb[j] != '*'
            && (ca[i] == '?'
                || cb[j] == '?'
                || ca[i].eq_ignore_ascii_case(&cb[j])
                || ca[i].to_lowercase().eq(cb[j].to_lowercase()))
        {
            push(i + 1, j + 1, 1);
        }
    }
    false
}

/// Symmetric glob overlap predicate (`globs_overlap(a, b) == globs_overlap(b, a)`): returns `true`
/// iff there exists at least one concrete non-empty path matched by BOTH `a` and `b` (`ADR-0004`).
pub fn globs_overlap(a: &str, b: &str) -> bool {
    let (Some(pa), Some(pb)) = (normalize_glob_segments(a), normalize_glob_segments(b)) else {
        return false;
    };
    let la = pa.len();
    let lb = pb.len();
    let stride_j = lb + 1;
    let total_states = (la + 1) * stride_j * 2;
    let mut visited = vec![false; total_states];
    let idx = |i: usize, j: usize, ne: usize| ((i * stride_j) + j) * 2 + ne;

    let mut q = VecDeque::new();
    visited[idx(0, 0, 0)] = true;
    q.push_back((0usize, 0usize, 0usize));

    while let Some((i, j, ne)) = q.pop_front() {
        if i == la && j == lb && ne == 1 {
            return true;
        }
        let mut push = |ni: usize, nj: usize, nne: usize| {
            let k = idx(ni, nj, nne);
            if !visited[k] {
                visited[k] = true;
                q.push_back((ni, nj, nne));
            }
        };
        if i < la && pa[i] == "**" {
            push(i + 1, j, ne);
            if j < lb && pb[j] == "**" {
                if ne == 0 {
                    push(i, j, 1);
                }
            } else if j < lb {
                push(i, j + 1, 1);
            }
        }
        if j < lb && pb[j] == "**" {
            push(i, j + 1, ne);
            if i < la && pa[i] != "**" {
                push(i + 1, j, 1);
            }
        }
        if i < la
            && j < lb
            && pa[i] != "**"
            && pb[j] != "**"
            && segment_patterns_overlap(pa[i], pb[j])
        {
            push(i + 1, j + 1, 1);
        }
    }
    false
}

/// Sound fail-closed single-segment subsumption: returns `true` ONLY when every string matched by
/// `target_seg` is guaranteed to also match `scope_seg` (`L(target_seg) ⊆ L(scope_seg)`).
fn segment_subsumes(scope_seg: &str, target_seg: &str) -> bool {
    let sc: Vec<char> = scope_seg.chars().collect();
    let tc: Vec<char> = target_seg.chars().collect();
    let ls = sc.len();
    let lt = tc.len();
    if ls == 0 || lt == 0 || ls.saturating_mul(lt) > 4096 {
        return false;
    }
    let mut dp = vec![vec![false; lt + 1]; ls + 1];
    dp[ls][lt] = true;
    for si in (0..ls).rev() {
        if sc[si] == '*' {
            dp[si][lt] = dp[si + 1][lt];
        }
    }
    for si in (0..ls).rev() {
        for ti in (0..lt).rev() {
            dp[si][ti] = if sc[si] == '*' {
                dp[si + 1][ti] || dp[si][ti + 1]
            } else if tc[ti] == '*' {
                false
            } else if sc[si] == '?' {
                dp[si + 1][ti + 1]
            } else if tc[ti] == '?' {
                false
            } else {
                sc[si] == tc[ti] && dp[si + 1][ti + 1]
            };
        }
    }
    dp[0][0]
}

/// Sound fail-closed glob containment: returns `true` ONLY when every concrete path matched by
/// `target_glob` is guaranteed to also match `scope_glob` (`L(target_glob) ⊆ L(scope_glob)`).
fn glob_subsumes(scope_glob: &str, target_glob: &str) -> bool {
    let (Some(s_segs), Some(t_segs)) = (
        normalize_glob_segments(scope_glob),
        normalize_glob_segments(target_glob),
    ) else {
        return false;
    };
    let ls = s_segs.len();
    let lt = t_segs.len();
    let mut dp = vec![vec![false; lt + 1]; ls + 1];
    dp[ls][lt] = true;
    for si in (0..ls).rev() {
        if s_segs[si] == "**" {
            dp[si][lt] = dp[si + 1][lt];
        }
    }
    for si in (0..ls).rev() {
        for ti in (0..lt).rev() {
            dp[si][ti] = if s_segs[si] == "**" {
                dp[si + 1][ti] || dp[si][ti + 1]
            } else if t_segs[ti] == "**" {
                false
            } else {
                segment_subsumes(s_segs[si], t_segs[ti]) && dp[si + 1][ti + 1]
            };
        }
    }
    dp[0][0]
}

/// Asymmetric maintainer scope containment check (`ADR-0004`):
/// - Rejects any target path containing `..` traversal segments, NUL/control bytes, or `\`.
/// - Global maintainers (omitted `scopes` or containing `"**"`) cover all valid target paths
///   including unscoped (empty) global decisions.
/// - Scoped maintainers NEVER cover unscoped (empty) global targets; for scoped targets, EVERY
///   target glob/path must be strictly subsumed by at least one maintainer scope (`L(target) ⊆ L(scope)`).
pub fn maintainer_scope_covers_target(scopes: &[String], target_paths: &[String]) -> bool {
    let mut clean_targets: Vec<&str> = Vec::new();
    for raw in target_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if normalize_glob_segments(trimmed).is_none() {
            return false;
        }
        clean_targets.push(trimmed);
    }
    if is_global_scope_list(scopes) {
        return true;
    }
    if clean_targets.is_empty() {
        return false;
    }
    clean_targets
        .iter()
        .all(|t| scopes.iter().any(|s| glob_subsumes(s, t)))
}

impl MaintainersRegistry {
    /// Number of maintainers whose keys are active (not revoked) at `now_iso`.
    pub fn active_count(&self, now_iso: &str) -> usize {
        self.maintainers.iter().filter(|m| m.is_active_at(now_iso)).count()
    }

    /// Return the effective M-of-N HITL quorum required at `now_iso`.
    ///
    /// Fails closed: when a registry is configured but has zero active maintainers, the
    /// returned quorum is [`UNSATISFIABLE_QUORUM`] so no approval count can ever satisfy it
    /// (never silently dropping to an unsigned 1-of-N).
    pub fn effective_quorum(&self, is_high_risk: bool, now_iso: &str) -> usize {
        let active = self.active_count(now_iso);
        if active == 0 {
            return UNSATISFIABLE_QUORUM;
        }
        if !is_high_risk {
            self.quorum_two_way_door.unwrap_or(1).max(1)
        } else if let Some(q) = self.quorum_one_way_door {
            q.max(1)
        } else if active >= 2 {
            2
        } else {
            1
        }
    }

    /// Single Source-of-Truth policy evaluator (`ADR-0004`): matches all applicable
    /// `[[approval_policies]]` against `target`, computes the most-restrictive union of quorum,
    /// `required_roles`, and `veto_roles` while monotonically honoring `policy_lock_quorum_floor`,
    /// resolves active scope-eligible maintainers at trusted `now_iso`, and flags unsatisfiable
    /// policies fail-closed.
    pub fn evaluate_effective_policy(
        &self,
        target: &DecisionScopeTarget<'_>,
        policy_lock_quorum_floor: usize,
        now_iso: &str,
    ) -> EffectiveApprovalPolicy {
        let effective_high_risk = target.is_high_risk || target.is_constitutional;
        let base_quorum = self.effective_quorum(effective_high_risk, now_iso);

        let mut target_risk_set: BTreeSet<String> = target
            .risk_tags
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        target_risk_set.insert(if effective_high_risk {
            "one_way_door".to_string()
        } else {
            "two_way_door".to_string()
        });
        if target.is_constitutional {
            target_risk_set.insert("constitutional".to_string());
        }

        let clean_target_paths: Vec<String> = target
            .path_globs
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let target_paths_malformed = clean_target_paths
            .iter()
            .any(|p| normalize_glob_segments(p).is_none());

        let mut matched_policy_names = Vec::new();
        let mut policy_min_quorum_max = 1usize;
        let mut required_roles = BTreeSet::new();
        let mut veto_roles = BTreeSet::new();

        for policy in &self.approval_policies {
            let path_matches = policy.path_globs.is_empty()
                || clean_target_paths.is_empty()
                || target_paths_malformed
                || policy
                    .path_globs
                    .iter()
                    .any(|pg| clean_target_paths.iter().any(|tg| globs_overlap(pg, tg)));
            let risk_matches = policy.risk_tags.is_empty()
                || policy
                    .risk_tags
                    .iter()
                    .any(|rt| target_risk_set.contains(&rt.trim().to_ascii_lowercase()));
            if path_matches && risk_matches {
                matched_policy_names.push(policy.name.clone());
                if let Some(q) = policy.min_quorum {
                    policy_min_quorum_max = policy_min_quorum_max.max(q);
                }
                for r in &policy.required_roles {
                    let norm = r.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        required_roles.insert(norm);
                    }
                }
                for r in &policy.veto_roles {
                    let norm = r.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        veto_roles.insert(norm);
                    }
                }
            }
        }

        let effective_min_quorum = if base_quorum == UNSATISFIABLE_QUORUM {
            UNSATISFIABLE_QUORUM
        } else {
            base_quorum
                .max(policy_lock_quorum_floor.max(1))
                .max(policy_min_quorum_max)
        };

        let mut eligible_maintainer_ids = BTreeSet::new();
        let mut eligible_vetoer_ids = BTreeSet::new();
        let mut eligible_roles = BTreeSet::new();

        for m in &self.maintainers {
            if !m.is_active_at(now_iso) {
                continue;
            }
            if !maintainer_scope_covers_target(&m.scopes, &clean_target_paths) {
                continue;
            }
            let role_norm = m.role.trim().to_ascii_lowercase();
            eligible_maintainer_ids.insert(m.id.clone());
            eligible_roles.insert(role_norm.clone());
            if veto_roles.contains(&role_norm) {
                eligible_vetoer_ids.insert(m.id.clone());
            }
        }

        let unsatisfiable_reason = if target_paths_malformed {
            Some("UNSATISFIABLE_QUORUM: target path_globs contains forbidden traversal/control sequence".to_string())
        } else if effective_min_quorum == UNSATISFIABLE_QUORUM || self.active_count(now_iso) == 0 {
            Some("UNSATISFIABLE_QUORUM: zero active maintainers in registry".to_string())
        } else if eligible_maintainer_ids.len() < effective_min_quorum {
            Some(format!(
                "UNSATISFIABLE_QUORUM: effective_min_quorum={effective_min_quorum} exceeds {} active scope-eligible maintainer(s)",
                eligible_maintainer_ids.len()
            ))
        } else {
            let missing: Vec<String> = required_roles
                .iter()
                .filter(|r| !eligible_roles.contains(r.as_str()))
                .cloned()
                .collect();
            if missing.is_empty() {
                None
            } else {
                Some(format!(
                    "MISSING_REQUIRED_ROLE: no active scope-eligible maintainer holds required role(s): {}",
                    missing.join(", ")
                ))
            }
        };

        EffectiveApprovalPolicy {
            matched_policy_names,
            effective_min_quorum,
            required_roles,
            veto_roles,
            eligible_maintainer_ids,
            eligible_vetoer_ids,
            unsatisfiable_reason,
        }
    }

    /// Evaluate cryptographically verified approver and vetoer IDs against the effective policy
    /// with strict deny-overrides-allow veto precedence, `now_iso` revocation checks, asymmetric
    /// maintainer scope enforcement, `BTreeSet` distinct-signer deduplication, and fail-closed
    /// unsatisfiability detection (`ADR-0004`).
    pub fn evaluate_decision_signatures(
        &self,
        target: &DecisionScopeTarget<'_>,
        policy_lock_quorum_floor: usize,
        now_iso: &str,
        verified_approvers: &[String],
        verified_vetoers: &[String],
    ) -> GovernanceVerdict {
        let effective_policy =
            self.evaluate_effective_policy(target, policy_lock_quorum_floor, now_iso);

        let eligible_approvers: BTreeSet<String> = verified_approvers
            .iter()
            .map(|id| id.trim())
            .filter(|id| effective_policy.eligible_maintainer_ids.contains(*id))
            .map(ToOwned::to_owned)
            .collect();

        let eligible_vetoers: BTreeSet<String> = verified_vetoers
            .iter()
            .map(|id| id.trim())
            .filter(|id| effective_policy.eligible_vetoer_ids.contains(*id))
            .map(ToOwned::to_owned)
            .collect();

        // Deny-overrides-allow: any single verified authorized veto unconditionally blocks.
        if !eligible_vetoers.is_empty() {
            let veto_list: Vec<&str> = eligible_vetoers.iter().map(String::as_str).collect();
            let reason = format!(
                "VETOED_BY_MAINTAINER: blocked by authorized vetoer(s): {}",
                veto_list.join(", ")
            );
            return GovernanceVerdict::Vetoed {
                effective_policy,
                verified_approvers: eligible_approvers,
                verified_vetoers: eligible_vetoers,
                reason,
            };
        }

        let mut approved_roles = BTreeSet::new();
        for m in &self.maintainers {
            if eligible_approvers.contains(&m.id) {
                approved_roles.insert(m.role.trim().to_ascii_lowercase());
            }
        }
        let missing_roles: BTreeSet<String> = effective_policy
            .required_roles
            .iter()
            .filter(|r| !approved_roles.contains(r.as_str()))
            .cloned()
            .collect();

        if let Some(reason) = effective_policy.unsatisfiable_reason.clone() {
            return GovernanceVerdict::Denied {
                effective_policy,
                verified_approvers: eligible_approvers,
                missing_roles,
                reason,
            };
        }

        if !missing_roles.is_empty() {
            let missing_list: Vec<&str> = missing_roles.iter().map(String::as_str).collect();
            let reason = format!(
                "MISSING_REQUIRED_ROLE: missing approval(s) from required role(s): {}",
                missing_list.join(", ")
            );
            return GovernanceVerdict::Denied {
                effective_policy,
                verified_approvers: eligible_approvers,
                missing_roles,
                reason,
            };
        }

        if eligible_approvers.len() < effective_policy.effective_min_quorum {
            let reason = format!(
                "INSUFFICIENT_QUORUM: got {} active scope-eligible approval(s), require {}",
                eligible_approvers.len(),
                effective_policy.effective_min_quorum
            );
            return GovernanceVerdict::Denied {
                effective_policy,
                verified_approvers: eligible_approvers,
                missing_roles,
                reason,
            };
        }

        GovernanceVerdict::Approved {
            effective_policy,
            verified_approvers: eligible_approvers,
        }
    }

}
