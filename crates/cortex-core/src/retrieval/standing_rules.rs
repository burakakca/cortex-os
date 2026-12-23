//! Compact unscoped standing workflow rule collector for Step-1 `PreInvocation` recall (`DF-314-45`).
//!
//! Guarantees:
//! - Strictly `NodeType::Rule`, `EpistemicStatus::HumanVerified`, `StageStatus::Active`,
//!   `path_globs` absent, metadata-stripped `body.len() <= 512`, and `namespace` + `egress_mode`
//!   filtered via `ActiveSnapshot` (zero `local_only` leakage under `cloud_llm`, zero
//!   cross-namespace BOLA).
//! - Hard-bounded to `<= 2` rules and `<= 180` estimated BPE tokens so Rank #1–#2 task ADRs and
//!   the `1200`-token envelope budget are never starved.
//! - Zero static stop-word lexicons (`ADR-0008`).

#![forbid(unsafe_code)]

use super::{collect_live_namespace_nodes, normalize_retrieval_egress};
use crate::rcu::{ActiveSnapshot, IndexedNode};
use crate::schema::{EpistemicStatus, NodeType, Reversibility, Sensitivity};
use std::cmp::Reverse;
use std::collections::HashSet;

/// Maximum metadata-stripped UTF-8 byte length for a compact unscoped standing workflow rule (`DF-314-45`).
pub const MAX_STANDING_RULE_BODY_BYTES: usize = 512;

/// Maximum number of standing workflow rules injected on a fresh Step-1 session (`DF-314-45`).
pub const MAX_STANDING_WORKFLOW_RULES: usize = 2;

/// Maximum total estimated BPE tokens reserved for Step-1 standing workflow rules (`DF-314-45`).
pub const MAX_STANDING_WORKFLOW_TOKENS: usize = 180;

/// Compact unscoped standing workflow rule selected from `ActiveSnapshot` for Step-1 injection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingWorkflowRule {
    pub uid: String,
    pub namespace: String,
    pub node_type: NodeType,
    pub title: String,
    pub body: String,
    pub reversibility: Reversibility,
    pub epistemic_status: EpistemicStatus,
    pub sensitivity: Sensitivity,
    pub valid_from: String,
    pub wal_seq: u64,
    pub review_horizon_days: i64,
    pub review_due: bool,
    pub last_reviewed_at: Option<String>,
    pub contest_status: Option<String>,
    pub estimated_tokens: usize,
}

/// Estimate rendered BPE tokens (including `<node ...>` framing overhead) for one standing rule.
#[inline]
pub fn estimate_standing_rule_tokens(uid: &str, title: &str, body: &str) -> usize {
    crate::bpe_budget::estimate_bpe_tokens(uid)
        .saturating_add(crate::bpe_budget::estimate_bpe_tokens(title))
        .saturating_add(crate::bpe_budget::estimate_bpe_tokens(body))
        .saturating_add(16)
}

/// Collect up to `max_rules` (`<= 2`) compact unscoped `HUMAN_VERIFIED` `ACTIVE` `Rule` entries
/// for `namespace` and `egress_mode` within `max_tokens` (`<= 180`) total estimated BPE tokens.
///
/// Walks newest delta overlay entries before base snapshot slots and records every
/// namespace-matching UID in `seen_uids` before applying filters so newer tombstones or tightened
/// sensitivity updates strictly mask stale base slots.
pub fn collect_standing_workflow_rules(
    snap: &ActiveSnapshot,
    namespace: &str,
    egress_mode: &str,
    now_iso_opt: Option<&str>,
    exclude_uids: &HashSet<&str>,
    max_rules: usize,
    max_tokens: usize,
) -> Vec<StandingWorkflowRule> {
    if max_rules == 0 || max_tokens == 0 {
        return Vec::new();
    }
    let effective_egress = normalize_retrieval_egress(egress_mode);
    let mut eligible: Vec<(&IndexedNode, String, usize)> = Vec::new();

    for n in collect_live_namespace_nodes(snap, namespace, effective_egress) {
        if n.node_type != NodeType::Rule
            || n.epistemic_status != EpistemicStatus::HumanVerified
            || exclude_uids.contains(n.uid.as_str())
        {
            continue;
        }
        if !crate::path_globs::extract_path_globs_from_text(&n.body).is_empty() {
            continue;
        }
        let cleaned_body = crate::bpe_budget::strip_node_metadata_headers(&n.body);
        if cleaned_body.len() > MAX_STANDING_RULE_BODY_BYTES || cleaned_body.trim().is_empty() {
            continue;
        }
        let est_tokens = estimate_standing_rule_tokens(&n.uid, &n.title, &cleaned_body);
        if est_tokens <= max_tokens {
            eligible.push((n, cleaned_body, est_tokens));
        }
    }

    eligible.sort_by(|(a, _, _), (b, _, _)| {
        (a.reversibility != Reversibility::OneWayDoor)
            .cmp(&(b.reversibility != Reversibility::OneWayDoor))
            .then_with(|| {
                crate::util::parse_canonical_utc_sort_key(&b.valid_from)
                    .cmp(&crate::util::parse_canonical_utc_sort_key(&a.valid_from))
            })
            .then_with(|| Reverse(a.wal_seq).cmp(&Reverse(b.wal_seq)))
            .then_with(|| a.uid.as_str().cmp(b.uid.as_str()))
    });

    let mut out = Vec::with_capacity(max_rules.min(eligible.len()));
    let mut used_tokens = 0usize;
    for (n, cleaned_body, est_tokens) in eligible {
        if out.len() >= max_rules {
            break;
        }
        if used_tokens.saturating_add(est_tokens) > max_tokens {
            continue;
        }
        let lc = snap.node_lifecycle_for(
            &n.namespace,
            &n.uid,
            &n.valid_from,
            n.review_horizon_days,
            now_iso_opt,
        );
        used_tokens = used_tokens.saturating_add(est_tokens);
        out.push(StandingWorkflowRule {
            uid: n.uid.clone(),
            namespace: n.namespace.clone(),
            node_type: n.node_type,
            title: n.title.clone(),
            body: cleaned_body,
            reversibility: n.reversibility,
            epistemic_status: n.epistemic_status,
            sensitivity: n.sensitivity,
            valid_from: n.valid_from.clone(),
            wal_seq: n.wal_seq.max(1),
            review_horizon_days: n.review_horizon_days,
            review_due: lc.review_due,
            last_reviewed_at: lc.last_reviewed_at,
            contest_status: lc.contest_status,
            estimated_tokens: est_tokens,
        });
    }
    out
}

/// Collect up to `max_axioms` verified constitutional axioms (`EpistemicStatus::Constitutional` or
/// verified `NodeType::Axiom`) for `namespace` and `egress_mode` from `ActiveSnapshot` in
/// deterministic `uid` order, without requiring query keywords.
pub fn collect_bootstrap_constitutional_axioms(
    snap: &ActiveSnapshot,
    namespace: &str,
    egress_mode: &str,
    now_iso_opt: Option<&str>,
    max_axioms: usize,
) -> Vec<StandingWorkflowRule> {
    if max_axioms == 0 {
        return Vec::new();
    }
    let effective_egress = normalize_retrieval_egress(egress_mode);
    let mut eligible: Vec<(&IndexedNode, String, usize)> = Vec::new();
    for n in collect_live_namespace_nodes(snap, namespace, effective_egress) {
        let is_verified_axiom = n.epistemic_status == EpistemicStatus::Constitutional
            || (n.node_type == NodeType::Axiom
                && n.epistemic_status == EpistemicStatus::HumanVerified);
        if !is_verified_axiom {
            continue;
        }
        let cleaned_body = crate::bpe_budget::strip_node_metadata_headers(&n.body);
        if cleaned_body.trim().is_empty() {
            continue;
        }
        let est_tokens = estimate_standing_rule_tokens(&n.uid, &n.title, &cleaned_body);
        eligible.push((n, cleaned_body, est_tokens));
    }
    eligible.sort_by(|(a, _, _), (b, _, _)| a.uid.as_str().cmp(b.uid.as_str()));
    eligible
        .into_iter()
        .take(max_axioms)
        .map(|(n, cleaned_body, est_tokens)| {
            let lc = snap.node_lifecycle_for(
                &n.namespace,
                &n.uid,
                &n.valid_from,
                n.review_horizon_days,
                now_iso_opt,
            );
            StandingWorkflowRule {
                uid: n.uid.clone(),
                namespace: n.namespace.clone(),
                node_type: n.node_type,
                title: n.title.clone(),
                body: cleaned_body,
                reversibility: n.reversibility,
                epistemic_status: n.epistemic_status,
                sensitivity: n.sensitivity,
                valid_from: n.valid_from.clone(),
                wal_seq: n.wal_seq.max(1),
                review_horizon_days: n.review_horizon_days,
                review_due: lc.review_due,
                last_reviewed_at: lc.last_reviewed_at,
                contest_status: lc.contest_status,
                estimated_tokens: est_tokens,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rcu::RcuIndex;
    use crate::schema::StageStatus;

    #[allow(clippy::too_many_arguments)]
    fn mk_node(
        rowid_id: i64,
        uid: &str,
        ns: &str,
        node_type: NodeType,
        epistemic_status: EpistemicStatus,
        stage_status: StageStatus,
        sensitivity: Sensitivity,
        reversibility: Reversibility,
        title: &str,
        body: &str,
        wal_seq: u64,
    ) -> IndexedNode {
        IndexedNode {
            rowid_id,
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type,
            title: title.to_string(),
            body: body.to_string(),
            reversibility,
            epistemic_status,
            stage_status,
            sensitivity,
            model_id: "det-v1".to_string(),
            wal_seq,
            valid_from: "2026-01-01".to_string(),
            review_horizon_days: 180,
        }
    }

    #[test]
    fn df314_45_collect_standing_rules_enforces_filters_caps_egress_and_namespace_isolation() {
        let rcu = RcuIndex::new("det-v1");
        let unit = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
        let ns = "ws:standing-a";

        let nodes = vec![
            // Eligible #1 (one_way_door, shareable)
            mk_node(
                1,
                "RULE-BRANCH-OFF-MAIN",
                ns,
                NodeType::Rule,
                EpistemicStatus::HumanVerified,
                StageStatus::Active,
                Sensitivity::Shareable,
                Reversibility::OneWayDoor,
                "Branch Off Main",
                "Before multi-file edits, verify active Git branch; switch to feat/<slug> if on main.",
                10,
            ),
            // Eligible #2 (two_way_door, public)
            mk_node(
                2,
                "RULE-VERIFY-GATES",
                ns,
                NodeType::Rule,
                EpistemicStatus::HumanVerified,
                StageStatus::Active,
                Sensitivity::Public,
                Reversibility::TwoWayDoor,
                "Run Static Gates",
                "Run mise run ci-fast before opening a pull request.",
                11,
            ),
            // Eligible #3 (capped out by MAX_STANDING_WORKFLOW_RULES=2 because lower wal_seq)
            mk_node(
                3,
                "RULE-THIRD-CAPPED",
                ns,
                NodeType::Rule,
                EpistemicStatus::HumanVerified,
                StageStatus::Active,
                Sensitivity::Public,
                Reversibility::TwoWayDoor,
                "Third Workflow Rule",
                "Keep commit messages concise and imperative.",
                5,
            ),
            // Excluded under cloud_llm (`local_only`)
            mk_node(
                4,
                "RULE-LOCAL-SECRET",
                ns,
                NodeType::Rule,
                EpistemicStatus::HumanVerified,
                StageStatus::Active,
                Sensitivity::LocalOnly,
                Reversibility::OneWayDoor,
                "Local Only Secret Rule",
                "Internal credential handling workflow.",
                99,
            ),
            // Excluded: other namespace (BOLA wall)
            mk_node(
                5,
                "RULE-OTHER-NS",
                "ws:standing-b",
                NodeType::Rule,
                EpistemicStatus::HumanVerified,
                StageStatus::Active,
                Sensitivity::Public,
                Reversibility::OneWayDoor,
                "Other Workspace Rule",
                "Must never leak across namespaces.",
                100,
            ),
            // Excluded: path_globs present (scoped rule, not global standing workflow rule)
            mk_node(
                6,
                "RULE-SCOPED-GLOB",
                ns,
                NodeType::Rule,
                EpistemicStatus::HumanVerified,
                StageStatus::Active,
                Sensitivity::Public,
                Reversibility::OneWayDoor,
                "Scoped Glob Rule",
                "path_globs: [\"crates/cortex-core/**\"]\nEnforce pure Rust inside core.",
                101,
            ),
            // Excluded: body > 512 bytes
            mk_node(
                7,
                "RULE-TOO-LONG",
                ns,
                NodeType::Rule,
                EpistemicStatus::HumanVerified,
                StageStatus::Active,
                Sensitivity::Public,
                Reversibility::OneWayDoor,
                "Long Rule",
                &"Keep rules concise for Step-1 injection. ".repeat(20),
                102,
            ),
            // Excluded: NodeType::Decision (not Rule)
            mk_node(
                8,
                "DEC-NOT-RULE",
                ns,
                NodeType::Decision,
                EpistemicStatus::HumanVerified,
                StageStatus::Active,
                Sensitivity::Public,
                Reversibility::OneWayDoor,
                "Architecture Decision",
                "Decisions are recalled by query, not standing rule slot.",
                103,
            ),
            // Excluded: EpistemicStatus::Provisional
            mk_node(
                9,
                "RULE-PROVISIONAL",
                ns,
                NodeType::Rule,
                EpistemicStatus::Provisional,
                StageStatus::Active,
                Sensitivity::Public,
                Reversibility::OneWayDoor,
                "Unverified Rule",
                "Must remain quarantined until human approval.",
                104,
            ),
        ];

        for n in nodes {
            rcu.upsert_node(None, n, unit.clone(), "2026-12-06T00:00:00Z")
                .expect("upsert");
        }
        rcu.compact(None).expect("compact");
        let snap = rcu.load_snapshot();

        // 1. Under `cloud_llm`: returns <= 2 rules, <= 180 tokens, excludes local_only/other-ns/scoped/long/decision/provisional.
        let cloud_rules = collect_standing_workflow_rules(
            &snap,
            ns,
            "cloud_llm",
            Some("2026-12-06T00:00:00Z"),
            &HashSet::new(),
            MAX_STANDING_WORKFLOW_RULES,
            MAX_STANDING_WORKFLOW_TOKENS,
        );
        let cloud_uids: Vec<&str> = cloud_rules.iter().map(|r| r.uid.as_str()).collect();
        assert_eq!(
            cloud_uids,
            vec!["RULE-BRANCH-OFF-MAIN", "RULE-VERIFY-GATES"]
        );
        let total_tokens: usize = cloud_rules.iter().map(|r| r.estimated_tokens).sum();
        assert!(total_tokens <= MAX_STANDING_WORKFLOW_TOKENS);
        assert!(cloud_rules[0].review_due, "2026-01-01 + 180d <= 2026-12-06");

        // 2. Under `strictly_local`: `RULE-LOCAL-SECRET` (one_way_door, higher wal_seq=99) IS visible!
        let local_rules = collect_standing_workflow_rules(
            &snap,
            ns,
            "strictly_local",
            None,
            &HashSet::new(),
            MAX_STANDING_WORKFLOW_RULES,
            MAX_STANDING_WORKFLOW_TOKENS,
        );
        let local_uids: Vec<&str> = local_rules.iter().map(|r| r.uid.as_str()).collect();
        assert_eq!(
            local_uids,
            vec!["RULE-LOCAL-SECRET", "RULE-BRANCH-OFF-MAIN"]
        );

        // 3. `exclude_uids` skips already-recalled rules cleanly without wasting a slot.
        let excluded = HashSet::from(["RULE-BRANCH-OFF-MAIN"]);
        let after_excl = collect_standing_workflow_rules(
            &snap,
            ns,
            "cloud_llm",
            None,
            &excluded,
            MAX_STANDING_WORKFLOW_RULES,
            MAX_STANDING_WORKFLOW_TOKENS,
        );
        let excl_uids: Vec<&str> = after_excl.iter().map(|r| r.uid.as_str()).collect();
        assert_eq!(excl_uids, vec!["RULE-VERIFY-GATES", "RULE-THIRD-CAPPED"]);

        // 4. Namespace `ws:standing-b` sees ONLY its own rule.
        let ns_b_rules = collect_standing_workflow_rules(
            &snap,
            "ws:standing-b",
            "cloud_llm",
            None,
            &HashSet::new(),
            MAX_STANDING_WORKFLOW_RULES,
            MAX_STANDING_WORKFLOW_TOKENS,
        );
        let ns_b_uids: Vec<&str> = ns_b_rules.iter().map(|r| r.uid.as_str()).collect();
        assert_eq!(ns_b_uids, vec!["RULE-OTHER-NS"]);

        // 5. Byte cap (`<= 512`) applies AFTER stripping metadata headers (`risk_tags:`), so a
        //    compact rule with a verbose `risk_tags:` header (> 512 raw bytes) is still admitted.
        let ns_meta = "ws:standing-meta";
        let meta_tags = (0..30)
            .map(|i| format!("  - governance-audit-tag-{i:02}"))
            .collect::<Vec<_>>()
            .join("\n");
        let meta_body =
            format!("risk_tags:\n{meta_tags}\nAlways verify release hashes before tagging.");
        assert!(meta_body.len() > MAX_STANDING_RULE_BODY_BYTES);
        rcu.upsert_node(
            None,
            mk_node(
                20,
                "RULE-META-STRIPPED",
                ns_meta,
                NodeType::Rule,
                EpistemicStatus::HumanVerified,
                StageStatus::Active,
                Sensitivity::Public,
                Reversibility::OneWayDoor,
                "Release Hash Check",
                &meta_body,
                200,
            ),
            unit,
            "2026-12-06T00:00:00Z",
        )
        .expect("upsert meta rule");
        let snap_meta = rcu.load_snapshot();
        let meta_rules = collect_standing_workflow_rules(
            &snap_meta,
            ns_meta,
            "cloud_llm",
            None,
            &HashSet::new(),
            MAX_STANDING_WORKFLOW_RULES,
            MAX_STANDING_WORKFLOW_TOKENS,
        );
        assert_eq!(meta_rules.len(), 1);
        assert_eq!(meta_rules[0].uid, "RULE-META-STRIPPED");
        assert_eq!(
            meta_rules[0].body,
            "Always verify release hashes before tagging."
        );
    }
}
