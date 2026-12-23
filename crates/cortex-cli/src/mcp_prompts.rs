//! MCP `prompts/list` & `prompts/get` Exocortex Prompt Workflows (`07-P1-3`, `#62`).

#![forbid(unsafe_code)]

use crate::mcp_stdio::JSONRPC_INVALID_PARAMS;
use cortex_core::is_valid_adr_uid;
use serde_json::{Value, json};

/// Canonical MCP `prompts/list` manifest exposing the 5 CORTEX-OS Exocortex prompt workflows.
pub fn mcp_prompts_manifest() -> Value {
    json!({
        "prompts": [
            {
                "name": "cortex-steelman",
                "description": "Run a pre-decision steelman challenge against an irreversible (one_way_door) architecture, schema, or trust-boundary choice.",
                "arguments": [
                    {
                        "name": "decision_summary",
                        "description": "Proposed architectural, schema, or security decision to stress-test.",
                        "required": true
                    },
                    {
                        "name": "reversibility",
                        "description": "one_way_door or two_way_door (defaults to one_way_door).",
                        "required": false
                    }
                ]
            },
            {
                "name": "cortex-teach-rule",
                "description": "Stage a persistent engineering rule or prohibition in PROVISIONAL quarantine for human /dev/tty approval.",
                "arguments": [
                    {
                        "name": "rule_title",
                        "description": "Concise title of the normative engineering rule.",
                        "required": true
                    },
                    {
                        "name": "rule_body",
                        "description": "Normative invariant statement and rationale.",
                        "required": true
                    }
                ]
            },
            {
                "name": "cortex-adr-draft",
                "description": "Draft a PROVISIONAL Architecture Decision Record under docs/adr/ after querying recall_context and running steelman checks.",
                "arguments": [
                    {
                        "name": "topic",
                        "description": "Subsystem or architectural problem the ADR addresses.",
                        "required": true
                    },
                    {
                        "name": "uid",
                        "description": "Optional ADR UID (e.g., ADR-YYYYMMDD-<6HEX>); omit to use suggested_adr_uid from cortex_steelman_challenge or cortex adr new-id.",
                        "required": false
                    }
                ]
            },
            {
                "name": "cortex-socratic",
                "description": "Guide exploration of an active_growth engineering domain using Socratic questions anchored to mastery domains and SCIP symbols.",
                "arguments": [
                    {
                        "name": "concept",
                        "description": "Target architectural mechanism or domain concept.",
                        "required": true
                    },
                    {
                        "name": "scip_symbol",
                        "description": "Optional SCIP symbol identifier to inspect.",
                        "required": false
                    }
                ]
            },
            {
                "name": "cortex-consolidate-review",
                "description": "Review memory consolidation candidates (duplicate pairs, expired review horizons, stale provisional rules) before human HITL approval.",
                "arguments": [
                    {
                        "name": "workspace",
                        "description": "Optional workspace path.",
                        "required": false
                    },
                    {
                        "name": "similarity_threshold",
                        "description": "Optional cosine similarity threshold (default 0.85).",
                        "required": false
                    }
                ]
            }
        ]
    })
}

fn require_str_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str, (i64, String)> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                JSONRPC_INVALID_PARAMS,
                format!("prompt requires non-empty string argument `{key}`"),
            )
        })
}

fn opt_str_arg<'a>(args: &'a Value, key: &str, default_val: &'a str) -> &'a str {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_val)
}

fn validate_prompt_adr_uid(raw_uid: &str) -> Result<&str, (i64, String)> {
    if raw_uid.contains("..")
        || raw_uid.contains('/')
        || raw_uid.contains('\\')
        || raw_uid.chars().any(char::is_control)
        || !is_valid_adr_uid(raw_uid)
    {
        return Err((
            JSONRPC_INVALID_PARAMS,
            format!("invalid ADR uid `{raw_uid}`; must match ^[A-Z][A-Z0-9_-]{{1,63}}$ with no path separators or control chars"),
        ));
    }
    Ok(raw_uid)
}

/// Render a standard MCP `prompts/get` payload for `name` and `args`.
pub fn render_mcp_prompt(name: &str, args: &Value) -> Result<Value, (i64, String)> {
    let (description, text) = match name {
        "cortex-steelman" => {
            let summary = require_str_arg(args, "decision_summary")?;
            let rev = opt_str_arg(args, "reversibility", "one_way_door");
            (
                "Pre-decision steelman challenge workflow",
                format!(
                    "Evaluate the following {rev} architectural decision:\n\n{summary}\n\n\
                     Steps:\n\
                     1. Call `recall_context` for prior decisions, <revoked_decisions>, and constitution axioms.\n\
                     2. Call `cortex_steelman_challenge` with `reversibility: \"{rev}\"`.\n\
                     3. Address every blind spot, failure mode, and reversibility constraint before writing code."
                ),
            )
        }
        "cortex-teach-rule" => {
            let title = require_str_arg(args, "rule_title")?;
            let body = require_str_arg(args, "rule_body")?;
            (
                "Stage persistent rule in PROVISIONAL HITL quarantine",
                format!(
                    "Stage the following team invariant without self-approving:\n\
                     - Title: {title}\n\
                     - Body: {body}\n\n\
                     Steps:\n\
                     1. Call `cortex_teach_rule` to create a PROVISIONAL node and pending `PROMOTE_TEACH_RULE` record.\n\
                     2. Return the `mutation_id` so the human operator can run `cortex approve <MUTATION_ID>` in `/dev/tty`."
                ),
            )
        }
        "cortex-adr-draft" => {
            let topic = require_str_arg(args, "topic")?;
            let explicit_uid = args
                .get("uid")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let body = if let Some(uid_raw) = explicit_uid {
                let uid = validate_prompt_adr_uid(uid_raw)?;
                format!(
                    "Draft a PROVISIONAL Architecture Decision Record (`{uid}`) for topic: {topic}.\n\n\
                     Steps:\n\
                     1. Call `recall_context` and `cortex_steelman_challenge` first.\n\
                     2. Write `docs/adr/{uid}.md` with `epistemic_status: \"PROVISIONAL\"` (never modify `_cortex/decisions/**` directly); optionally include `amends:`, `assumptions:`, `revisit_if:`, `exclude_path_globs:` (recall-only), and `verified_by:` in frontmatter.\n\
                     3. Run read-only `cortex adr lint docs/adr` and `cortex adr health` to verify schema and codebase-reality hygiene.\n\
                     4. Provide `cortex adr stamp --staged --db ~/.cortex/cortex.sqlite` (and `cortex adr amend` for narrow non-deprecating amendments, `cortex adr review` for lifecycle reaffirm/contest/deprecate transitions, or `cortex decide` when stamping without `--db`) as human `/dev/tty` handoff commands (never invoke mutating `cortex adr` commands yourself)."
                )
            } else {
                format!(
                    "Draft a PROVISIONAL Architecture Decision Record for topic: {topic}.\n\n\
                     Steps:\n\
                     1. Call `recall_context` and `cortex_steelman_challenge` first; use the collision-checked `suggested_adr_uid` (`ADR-YYYYMMDD-<6HEX>`) returned by `cortex_steelman_challenge`, or run read-only `cortex adr new-id`.\n\
                     2. Write `docs/adr/<UID>-<slug>.md` with `uid: <UID>` and `epistemic_status: \"PROVISIONAL\"` (never modify `_cortex/decisions/**` directly); optionally include `amends:`, `assumptions:`, `revisit_if:`, `exclude_path_globs:` (recall-only), and `verified_by:` in frontmatter.\n\
                     3. Run read-only `cortex adr lint docs/adr` and `cortex adr health` to verify schema and codebase-reality hygiene.\n\
                     4. Provide `cortex adr stamp --staged --db ~/.cortex/cortex.sqlite` (and `cortex adr amend` for narrow non-deprecating amendments, `cortex adr review` for lifecycle reaffirm/contest/deprecate transitions, or `cortex decide` when stamping without `--db`) as human `/dev/tty` handoff commands (never invoke mutating `cortex adr` commands yourself)."
                )
            };
            ("Draft a PROVISIONAL ADR under docs/adr/", body)
        }
        "cortex-socratic" => {
            let concept = require_str_arg(args, "concept")?;
            let symbol = opt_str_arg(args, "scip_symbol", "(none)");
            (
                "Socratic active_growth exploration anchored to SCIP symbols",
                format!(
                    "Explore `{concept}` (SCIP anchor: `{symbol}`) through guided inquiry.\n\n\
                     Steps:\n\
                     1. Call `cortex_socratic_explain` with `concept: \"{concept}\"`.\n\
                     2. Bridge the explanation to verified mastery domains and concrete repository symbols without boilerplate."
                ),
            )
        }
        "cortex-consolidate-review" => {
            let ws = opt_str_arg(args, "workspace", ".");
            let thresh = opt_str_arg(args, "similarity_threshold", "0.85");
            (
                "Review memory consolidation candidates for HITL approval",
                format!(
                    "Audit architectural memory hygiene for workspace `{ws}` (cosine threshold `{thresh}`).\n\n\
                     Steps:\n\
                     1. Run `cortex consolidate --json` (read-only dry-run) to inspect `duplicate_pair`, `expired_review_horizon`, and `stale_provisional` candidates.\n\
                     2. Run `cortex adr health --json` (read-only) to inspect codebase-reality ADR drift, dead `path_globs`, broken file/symbol citations, and review horizons.\n\
                     3. Summarize recommended human `/dev/tty` handoff commands (such as `cortex adr review <UID> --reaffirm|--contest|--deprecate`) for human approval; never invoke mutating `cortex adr` commands or auto-mutate `HUMAN_VERIFIED` nodes."
                ),
            )
        }
        other => {
            return Err((
                JSONRPC_INVALID_PARAMS,
                format!("unknown MCP prompt `{other}`"),
            ));
        }
    };

    Ok(json!({
        "description": description,
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": text
                }
            }
        ]
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adr_draft_prompt_validates_adr_uid_strictly() {
        let omitted = render_mcp_prompt("cortex-adr-draft", &json!({ "topic": "Auth" }))
            .expect("omitted uid succeeds");
        let omitted_text = omitted["messages"][0]["content"]["text"].as_str().unwrap();
        assert!(omitted_text.contains("suggested_adr_uid"), "{omitted_text}");
        assert!(omitted_text.contains("cortex adr new-id"), "{omitted_text}");

        let explicit = render_mcp_prompt("cortex-adr-draft", &json!({ "topic": "Auth", "uid": "ADR-0042" }))
            .expect("explicit legacy uid succeeds");
        assert!(explicit["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("docs/adr/ADR-0042.md"));

        let dated = render_mcp_prompt(
            "cortex-adr-draft",
            &json!({ "topic": "Auth", "uid": "ADR-20261215-A1B2C3" }),
        )
        .expect("explicit dated uid succeeds");
        assert!(dated["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("docs/adr/ADR-20261215-A1B2C3.md"));

        for bad in ["../etc/passwd", "ADR/001", "ADR\\001", "ADR-001\nINJECT", "adr-lower", ".."] {
            let (code, _) = render_mcp_prompt(
                "cortex-adr-draft",
                &json!({ "topic": "Auth", "uid": bad }),
            )
            .expect_err("hostile uid must fail");
            assert_eq!(code, JSONRPC_INVALID_PARAMS);
        }
    }
}
