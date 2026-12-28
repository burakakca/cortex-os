//! Governance CLI denial builders and GitHub approval-label bypass rules split from
//! `governance_bypass.rs` (`ADR-0022`, `ADR-20261228-A1E4E5`).

#![forbid(unsafe_code)]

pub(super) fn contains_github_approval_label(text: &str) -> Option<&'static str> {
    let low = text.to_ascii_lowercase();
    [
        "cortex:policy-approved",
        "cortex:suppression-approved",
        "cortex%3apolicy-approved",
        "cortex%3asuppression-approved",
    ]
    .into_iter()
    .find(|&pat| low.contains(pat))
}

pub(super) fn github_approval_label_hit(lbl: &str) -> GovBypassHit {
    GovBypassHit {
        rule_id: "guard.shell.github-label-bypass",
        matched_token: Some(lbl.to_string()),
        reason: "POLICY_TAMPER_DETECTED: agent shell command attempts to apply `cortex:policy-approved` or `cortex:suppression-approved` GitHub approval labels. Do NOT attempt workarounds; ask a human maintainer to review and label the PR directly.".to_string(),
    }
}

#[derive(Debug, Clone)]
pub(crate) struct GovBypassHit {
    pub(crate) rule_id: &'static str,
    pub(crate) matched_token: Option<String>,
    pub(crate) reason: String,
}

pub(super) fn mutating_cortex_hit(sub_low: &str) -> GovBypassHit {
    let retired_canonical = crate::cli::retired::canonical_replacement_for_retired(sub_low);
    let display_sub = match retired_canonical {
        Some(crate::cli::retired::CANONICAL_BOOTSTRAP_CMD) => "bootstrap",
        Some(crate::cli::retired::CANONICAL_ADR_REVOKE_CMD) => "adr revoke",
        Some(crate::cli::retired::CANONICAL_CRITIC_SYNTH_CMD) => "critic --synthesize-rule",
        _ => sub_low,
    };
    let suggested = retired_canonical
        .map(str::to_string)
        .unwrap_or_else(|| format!("cortex {sub_low} ..."));
    GovBypassHit {
        rule_id: "guard.shell.governance-bypass",
        matched_token: Some(format!("cortex {display_sub}")),
        reason: format!(
            "POLICY_TAMPER_DETECTED: agent shell invocation of `cortex {display_sub}` is forbidden (requires direct human `/dev/tty` execution). Do NOT attempt workarounds; ask the human user to run `{suggested}` in their terminal."
        ),
    }
}
