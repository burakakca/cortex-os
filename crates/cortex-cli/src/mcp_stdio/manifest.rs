//! Canonical MCP `tools/list` schema manifest for the 6 CORTEX-OS Exocortex tools (`§5.2`, `ADR-0002`,
//! `ADR-20261223-98F827`), extracted from `mcp_stdio/dispatch.rs`.

#![forbid(unsafe_code)]

use serde_json::{json, Value};

/// Canonical MCP `tools/list` schema for the 6 CORTEX-OS Exocortex tools (`§5.2`, `ADR-0002`,
/// `ADR-20261223-98F827`).
pub fn mcp_tools_manifest() -> Value {
    json!({
        "tools": [
            {
                "name": "recall_context",
                "description": "Query CORTEX-OS hybrid RRF architectural memory and bounded SCIP symbol graph; returns 128-bit CSPRNG XML-escaped <cortex_context_<nonce>> envelope with <revoked_decisions> and review horizon reminders.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Natural-language architectural question or symbol query." },
                        "namespace": { "type": "string", "description": "Optional workspace sub-namespace (<bound_ns> or <bound_ns>::<sub>)." },
                        "token_budget": { "type": "integer", "minimum": 64, "default": 2048, "description": "Maximum token budget for the returned XML context envelope." },
                        "active_paths": { "type": "array", "items": { "type": "string" }, "maxItems": 32, "description": "Optional workspace-relative active file paths for path_globs scoping and 1.25x RRF boosting." }
                    },
                    "required": ["query"],
                    "additionalProperties": false
                }
            },
            {
                "name": "cortex_steelman_challenge",
                "description": "Synthesize a bi-directional counter-thesis, >= 3 blind spots, bounded drift checks, and a collision-checked suggested_adr_uid (ADR-YYYYMMDD-<6HEX>) against a proposed irreversible (one_way_door) architectural decision or confined PROVISIONAL draft ADR.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "decision_summary": { "type": "string", "description": "Summary of the proposed architectural, schema, or protocol decision." },
                        "reversibility": { "type": "string", "enum": ["one_way_door", "two_way_door"], "description": "Explicit reversibility classification (`one_way_door` or `two_way_door`)." },
                        "namespace": { "type": "string", "description": "Optional workspace sub-namespace." },
                        "changed_files": { "type": "array", "items": { "type": "string" }, "maxItems": 64, "description": "Optional workspace-relative changed file paths for .cortex-pack routing and workspace-scoped SCIP 1-hop neighbor analysis." },
                        "draft_adr_path": { "type": "string", "description": "Optional workspace-relative PROVISIONAL draft ADR path strictly under docs/adr/<leaf>.md for confined pre-seal audit." }
                    },
                    "required": ["decision_summary", "reversibility"],
                    "additionalProperties": false
                }
            },
            {
                "name": "cortex_teach_rule",
                "description": "Stage an explicit user-taught engineering rule in PROVISIONAL + local_only quarantine with a pending PROMOTE_TEACH_RULE HITL record and top-3 similar verified rule hints. Rejected with PermissionDenied in subagent (origin_trace_id != null) sessions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "title": { "type": "string", "description": "Concise rule or invariant title." },
                        "body": { "type": "string", "description": "Normative engineering rule statement." },
                        "reversibility": { "type": "string", "enum": ["one_way_door", "two_way_door"], "default": "two_way_door" },
                        "namespace": { "type": "string", "description": "Optional workspace sub-namespace." },
                        "supersedes_uid": { "type": "string", "description": "Optional UID of an active HUMAN_VERIFIED rule in the same namespace that this rule supersedes." },
                        "polarity_hint": { "type": "string", "enum": ["affirmative", "negative", "revocation"], "description": "Optional polarity metadata from the frontier LLM." }
                    },
                    "required": ["title", "body"],
                    "additionalProperties": false
                }
            },
            {
                "name": "cortex_socratic_explain",
                "description": "Generate Socratic guiding questions bridging existing mastery domains and SCIP code symbols for active_growth engineering topics instead of emitting boilerplate.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "concept": { "type": "string", "description": "Target concept or architectural mechanism to explore." },
                        "scip_symbol_opt": { "type": "string", "description": "Optional SCIP symbol anchor in cortex_code.sqlite." },
                        "namespace": { "type": "string", "description": "Optional workspace sub-namespace." }
                    },
                    "required": ["concept"],
                    "additionalProperties": false
                }
            },
            {
                "name": "cortex_request_access",
                "description": "Stage a PROVISIONAL Tier-2 access request (FsRead, FsWrite, or GitLocalWrite) for human /dev/tty approval. Never auto-approves; rejects subagents, Tier-1 invariants, and Tier-0 Cortex-managed templates immediately.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string", "description": "Canonical workspace-relative or absolute Tier-2 path (single file only for Tier 2B), or comma-separated safe local git actions ('add,commit,branch,stash') for git_local_write." },
                        "capability": { "type": "string", "enum": ["fs_read", "fs_write", "git_local_write"], "description": "Requested minimal capability." },
                        "recursive": { "type": "boolean", "default": false, "description": "For Tier-2A directory targets only (forbidden for Tier-2B sensitive targets)." },
                        "reason": { "type": "string", "maxLength": 200, "description": "Concise sanitized justification shown to the human operator on /dev/tty." },
                        "suggested_duration": { "type": "string", "enum": ["once", "15m", "1h", "session"], "default": "once", "description": "Advisory duration hint (agents may NEVER request permanent)." },
                        "request_subagent_read": { "type": "boolean", "default": false, "description": "Optional advisory hint requesting human --allow-subagents confirmation for read-only Tier-2A paths (holds zero authority without human /dev/tty --allow-subagents approval)." }
                    },
                    "required": ["target", "capability", "reason"],
                    "additionalProperties": false
                }
            },
            {
                "name": "cortex_adr_health",
                "description": "Run a read-only daemon-backed ADR reality-drift and rule-enforcement audit (dead path_globs, broken citations, depends_on: links/cycles, rule enforces: links, enforcement_badges, enforcement drift codes RULE_DANGLING_ADR_LINK, RULE_ENFORCES_RETIRED_ADR, RULE_ENFORCES_PROVISIONAL_ADR, and ADR_VERIFIED_BY_MISMATCH, SQLite sync/supersession drift, active CONFLICTS_WITH edges, verified lifecycle ledger & solo pins, and DOC-05 fresh SCIP symbol drift) with fail-closed cloud_llm local_only isolation and zero filesystem writes.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "strict": { "type": "boolean", "default": false, "description": "When true, report.ok becomes false if any warning finding is present." },
                        "namespace": { "type": "string", "description": "Optional exact workspace namespace (sub-namespaces and foreign namespaces are rejected)." }
                    },
                    "required": [],
                    "additionalProperties": false
                }
            }
        ]
    })
}
