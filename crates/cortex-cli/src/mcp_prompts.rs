//! MCP `prompts/list` & `prompts/get` Exocortex prompt workflows.

#![forbid(unsafe_code)]

use crate::mcp_stdio::JSONRPC_INVALID_PARAMS;
use cortex_core::is_valid_adr_uid;
use serde_json::{Value, json};

/// Canonical MCP `prompts/list` manifest exposing the 6 CORTEX-OS Exocortex prompt workflows.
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
            },
            {
                "name": "cortex-adr-adversarial-review",
                "description": "Run an unprimed adversarial review of a PROVISIONAL ADR draft under docs/adr/ using cortex_steelman_challenge(draft_adr_path=...), recall_context, and read-only adr health/lint.",
                "arguments": [
                    {
                        "name": "draft_adr_path",
                        "description": "Workspace-relative PROVISIONAL draft ADR path strictly under docs/adr/<leaf>.md.",
                        "required": true
                    },
                    {
                        "name": "uid",
                        "description": "Optional ADR UID matching ^[A-Z][A-Z0-9_-]{1,63}$.",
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

const MAX_PROMPT_DRAFT_ADR_PATH_BYTES: usize = 256;

fn validate_prompt_allowed_keys(
    args: &Value,
    allowed: &[&str],
    prompt_name: &str,
) -> Result<(), (i64, String)> {
    let Some(obj) = args.as_object() else {
        return Err((
            JSONRPC_INVALID_PARAMS,
            format!("prompt `{prompt_name}` requires `arguments` to be a JSON object"),
        ));
    };
    let mut unexpected: Vec<&str> = obj
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed.contains(k))
        .collect();
    if !unexpected.is_empty() {
        unexpected.sort_unstable();
        return Err((
            JSONRPC_INVALID_PARAMS,
            format!(
                "prompt `{prompt_name}` rejects unknown argument key(s): {}",
                unexpected.join(", ")
            ),
        ));
    }
    Ok(())
}

/// Strictly validate `draft_adr_path` syntactically with zero filesystem I/O:
/// exact 3 segments `docs/adr/<leaf>.md` (exact lowercase ASCII `docs`, `adr`, `.md`),
/// `<= 256` bytes, and `<leaf>` restricted to `[A-Za-z0-9._-]` without leading `.` or `..`.
fn validate_prompt_draft_adr_path(raw: &str) -> Result<&str, (i64, String)> {
    if raw.is_empty()
        || raw.len() > MAX_PROMPT_DRAFT_ADR_PATH_BYTES
        || raw != raw.trim()
        || raw.contains('\\')
        || raw.contains('\0')
        || raw.chars().any(char::is_control)
    {
        return Err((
            JSONRPC_INVALID_PARAMS,
            "invalid `draft_adr_path`: expected exact 3-segment `docs/adr/<leaf>.md` (<= 256 bytes, no whitespace or control characters)".to_string(),
        ));
    }
    let mut segs = raw.split('/');
    let (Some(s0), Some(s1), Some(leaf), None) =
        (segs.next(), segs.next(), segs.next(), segs.next())
    else {
        return Err((
            JSONRPC_INVALID_PARAMS,
            "invalid `draft_adr_path`: expected exact 3 segments `docs/adr/<leaf>.md`".to_string(),
        ));
    };
    if s0 != "docs"
        || s1 != "adr"
        || leaf.len() <= 3
        || !leaf.ends_with(".md")
        || leaf.starts_with('.')
        || leaf.contains("..")
        || !leaf
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err((
            JSONRPC_INVALID_PARAMS,
            "invalid `draft_adr_path`: requires exact lowercase `docs/adr/` prefix, `.md` suffix, and `[A-Za-z0-9._-]` filename without leading `.` or `..`".to_string(),
        ));
    }
    Ok(raw)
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

fn render_teach_rule_prompt(args: &Value) -> Result<(&'static str, String), (i64, String)> {
    let title = require_str_arg(args, "rule_title")?;
    let body = require_str_arg(args, "rule_body")?;
    let text = format!(
        "Stage the following standing rule without self-approving:\n\
         - Title: {title}\n\
         - Body: {body}\n\n\
         Steps:\n\
         1. Call `cortex_teach_rule` (pass optional `supersedes_uid` and `polarity_hint` — `\"affirmative\"`, `\"negative\"`, or `\"revocation\"` — when replacing or revoking an existing rule) to stage a `PROVISIONAL` node and pending `PROMOTE_TEACH_RULE` record; inspect any returned `related_candidates` and `adr_unit_conflicts`.\n\
         2. Return the `mutation_id` so the human operator can run `/dev/tty` `cortex approve <MUTATION_ID> --sensitivity shareable` (bare `cortex approve` defaults fail-closed to `sensitivity=local_only`, which hides the rule from `cloud_llm` harnesses and blocks `cortex export-rule` under `cloud_llm`; add `--supersede <EXISTING_UID>` to deprecate a superseded rule).\n\
         3. For CI AST/SCIP enforcement, remember `.cortex/rules/**` and `policy.lock.json` are Tier-1 write-denied (`EXIT 78` — never edit them directly from an agent tool). Prepare the YAML diff for the human operator to run `/dev/tty` `cortex export-rule <RULE_UID>` (emits a `PROVISIONAL`, `severity: off` placeholder scaffold), replace the placeholder pattern and set a non-`off` active `severity`, annotate canonical `enforces: [ADR-UID]` plus explicit/inherited `sensitivity: public|shareable` and `epistemic_status: HUMAN_VERIFIED`, then verify via read-only `cortex rules lint` and seal via `/dev/tty` `cortex policy reseal`."
    );
    Ok(("Stage persistent rule in PROVISIONAL HITL quarantine", text))
}

fn render_adr_draft_prompt(args: &Value) -> Result<(&'static str, String), (i64, String)> {
    let topic = require_str_arg(args, "topic")?;
    let explicit_uid = args
        .get("uid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (header, step1, draft_target) = if let Some(uid_raw) = explicit_uid {
        let uid = validate_prompt_adr_uid(uid_raw)?;
        (
            format!(
                "Draft a PROVISIONAL Architecture Decision Record (`{uid}`) for topic: {topic}."
            ),
            "1. Call `recall_context` and `cortex_steelman_challenge` first.",
            format!("`docs/adr/{uid}.md` with `epistemic_status: \"PROVISIONAL\"`"),
        )
    } else {
        (
            format!("Draft a PROVISIONAL Architecture Decision Record for topic: {topic}."),
            "1. Call `recall_context` and `cortex_steelman_challenge` first; reuse the collision-checked `suggested_adr_uid` (`ADR-YYYYMMDD-<6HEX>`) or run read-only `cortex adr new-id --template standard|lightweight`.",
            "`docs/adr/<UID>-<slug>.md` with `uid: <UID>` and `epistemic_status: \"PROVISIONAL\"`"
                .to_string(),
        )
    };
    let body = format!(
        "{header}\n\n\
         Steps:\n\
         {step1}\n\
         2. Write {draft_target} (never edit sealed `HUMAN_VERIFIED` ADRs or `_cortex/decisions/**`); optionally include `amends:`, `depends_on:`, `assumptions:`, `revisit_if:`, and `exclude_path_globs:` (recall-only) in frontmatter. Prefer rule-side `enforces: [ADR-UID]` in `.cortex/rules/*.yml` over ADR-side `verified_by:` so sealed ADRs stay immutable and avoid `ADR_VERIFIED_BY_MISMATCH`. Keep the core body concise (~400–900 words, <= 8 KiB excluding frontmatter and `## Steelman Coverage`): lead `## Decision` with binding invariants, answer applicable Steelman blind spots concisely, and omit boilerplate bullets, internal helper inventories, and raw code snippets.\n\
         3. Call MCP `cortex_adr_health` (for full daemon-backed DB/SCIP/lifecycle-pin checks) and run read-only `cortex adr lint docs/adr` (or `cortex lint --health --json`) to verify schema, citations, and rule-enforcement parity.\n\
         4. Provide `/dev/tty` handoff commands: `cortex adr stamp --staged` (add `--no-db` strictly for stateless Git-only co-signing; or hand off `cortex adr amend`, `cortex adr review`, or `cortex decide` for non-Markdown decisions); never invoke mutating `cortex adr` commands yourself."
    );
    Ok(("Draft a PROVISIONAL ADR under docs/adr/", body))
}

fn render_consolidate_review_prompt(args: &Value) -> Result<(&'static str, String), (i64, String)> {
    let ws = opt_str_arg(args, "workspace", ".");
    let thresh = opt_str_arg(args, "similarity_threshold", "0.85");
    let text = format!(
        "Audit architectural memory hygiene for workspace `{ws}` (cosine threshold `{thresh}`).\n\n\
         Steps:\n\
         1. Call MCP `cortex_adr_health` (or run read-only `cortex adr health --json` in unsandboxed shells) to inspect codebase-reality ADR drift, dead `path_globs`, broken file/symbol citations, review horizons, and rule-enforcement link findings (`RULE_DANGLING_ADR_LINK`, `RULE_ENFORCES_RETIRED_ADR`, `RULE_ENFORCES_PROVISIONAL_ADR`, `ADR_VERIFIED_BY_MISMATCH`).\n\
         2. Provide the human `/dev/tty` dry-run handoff command `cortex consolidate --json` so the operator can inspect `duplicate_pair`, `expired_review_horizon`, and `stale_provisional` candidates (never invoke mutating governance CLI commands from an agent shell).\n\
         3. Summarize recommended human `/dev/tty` handoff commands (such as `cortex adr review <UID> --reaffirm|--contest|--deprecate`) for human approval; never auto-mutate `HUMAN_VERIFIED` nodes."
    );
    Ok((
        "Review memory consolidation candidates for HITL approval",
        text,
    ))
}

fn render_adr_adversarial_review_prompt(
    args: &Value,
) -> Result<(&'static str, String), (i64, String)> {
    validate_prompt_allowed_keys(
        args,
        &["draft_adr_path", "uid"],
        "cortex-adr-adversarial-review",
    )?;
    let raw_path = args
        .get("draft_adr_path")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            (
                JSONRPC_INVALID_PARAMS,
                "prompt requires string argument `draft_adr_path`".to_string(),
            )
        })?;
    let draft_path = validate_prompt_draft_adr_path(raw_path)?;
    let uid_clause = match args.get("uid") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                String::new()
            } else {
                let uid = validate_prompt_adr_uid(trimmed)?;
                format!(" (`{uid}`)")
            }
        }
        Some(_) => {
            return Err((
                JSONRPC_INVALID_PARAMS,
                "optional argument `uid` must be a string".to_string(),
            ));
        }
    };
    let text = format!(
        "Perform an unprimed, evidence-grounded adversarial review of the PROVISIONAL ADR draft at `{draft_path}`{uid_clause}.\n\n\
         Steps:\n\
         1. Call `cortex_steelman_challenge` with `draft_adr_path: \"{draft_path}\"` and `reversibility: \"one_way_door\"` to audit the draft against active canon, risk lenses, unit conflicts, and bounded codebase drift.\n\
         2. Call `recall_context` for the draft's target subsystem and referenced ADRs to verify active, amended, contested, and revoked precedents within egress visibility.\n\
         3. Call MCP `cortex_adr_health` (for full daemon-backed DB/SCIP/conflict/lifecycle-pin checks) and run read-only `cortex adr lint docs/adr` (or `cortex adr health --json`) to verify frontmatter hygiene (`amends:`/`supersedes:`/`depends_on:` cycles), citations, and rule-enforcement findings (`RULE_DANGLING_ADR_LINK`, `RULE_ENFORCES_RETIRED_ADR`, `RULE_ENFORCES_PROVISIONAL_ADR`, `ADR_VERIFIED_BY_MISMATCH`).\n\
         4. Critique explicitly: (a) blind spots, unstated assumptions, reversibility hazards, and unaddressed conflicts in `{draft_path}`, (b) stale, overdue, contested, or reality-drifted premises in prior ADRs, and (c) conciseness and retrieval hygiene (core body ~400–900 words / <= 8 KiB excl. frontmatter & Steelman, no boilerplate bullets, helper lists, or code dumps).\n\
         5. Report severity-ranked findings and exact human `/dev/tty` handoff commands (`cortex adr stamp --staged`, `cortex adr amend`, or `cortex adr review`); never modify sealed `HUMAN_VERIFIED` ADRs or invoke mutating `cortex` CLI commands."
    );
    Ok((
        "Unprimed adversarial review of a PROVISIONAL ADR draft",
        text,
    ))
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
        "cortex-teach-rule" => render_teach_rule_prompt(args)?,
        "cortex-adr-draft" => render_adr_draft_prompt(args)?,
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
        "cortex-consolidate-review" => render_consolidate_review_prompt(args)?,
        "cortex-adr-adversarial-review" => render_adr_adversarial_review_prompt(args)?,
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
        assert!(omitted_text.contains("cortex adr stamp --staged"), "{omitted_text}");
        assert!(omitted_text.contains("--no-db"), "{omitted_text}");
        assert!(
            !omitted_text.contains("cortex adr stamp --staged --db ~/.cortex/cortex.sqlite"),
            "{omitted_text}"
        );

        let explicit = render_mcp_prompt("cortex-adr-draft", &json!({ "topic": "Auth", "uid": "ADR-0042" }))
            .expect("explicit legacy uid succeeds");
        let explicit_text = explicit["messages"][0]["content"]["text"].as_str().unwrap();
        assert!(explicit_text.contains("docs/adr/ADR-0042.md"), "{explicit_text}");
        assert!(explicit_text.contains("cortex adr stamp --staged"), "{explicit_text}");
        assert!(explicit_text.contains("--no-db"), "{explicit_text}");
        assert!(
            !explicit_text.contains("cortex adr stamp --staged --db ~/.cortex/cortex.sqlite"),
            "{explicit_text}"
        );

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

    #[test]
    fn adversarial_review_prompt_enforces_stateless_path_and_schema_bounds() {
        let ok = render_mcp_prompt(
            "cortex-adr-adversarial-review",
            &json!({
                "draft_adr_path": "docs/adr/ADR-20261223-4A6AF8-boundary.md",
                "uid": "ADR-20261223-4A6AF8"
            }),
        )
        .expect("canonical uppercase UID in leaf must succeed");
        let text = ok["messages"][0]["content"]["text"].as_str().unwrap();
        assert!(text.contains("docs/adr/ADR-20261223-4A6AF8-boundary.md"));
        assert!(text.contains("cortex_steelman_challenge"));
        assert!(text.contains("cortex adr stamp --staged"), "{text}");
        assert!(
            !text.contains("cortex adr stamp --staged --db ~/.cortex/cortex.sqlite"),
            "{text}"
        );

        // Reject extra unknown keys (`additionalProperties: false`).
        let (code, _) = render_mcp_prompt(
            "cortex-adr-adversarial-review",
            &json!({
                "draft_adr_path": "docs/adr/ADR-20261223-4A6AF8.md",
                "extra_key": "nope"
            }),
        )
        .expect_err("unknown arg key must fail");
        assert_eq!(code, JSONRPC_INVALID_PARAMS);

        // Reject uppercase prefix/suffix, traversal, dotfiles, quotes, whitespace, backticks, > 256 B.
        let long_path = format!("docs/adr/{}.md", "A".repeat(260));
        for bad_path in [
            "",
            "Docs/adr/ADR-1.md",
            "docs/ADR/ADR-1.md",
            "docs/adr/ADR-1.MD",
            "docs/adr/.env.md",
            "docs/adr/a..b.md",
            "docs/adr/sub/ADR-1.md",
            "docs/adr/ADR 1.md",
            "docs/adr/ADR\"1.md",
            "docs/adr/ADR`1.md",
            " docs/adr/ADR-1.md",
            "docs/adr/ADR-1.md ",
            "../docs/adr/ADR-1.md",
            "_cortex/decisions/ADR-1.md",
            long_path.as_str(),
        ] {
            let (err_code, _) = render_mcp_prompt(
                "cortex-adr-adversarial-review",
                &json!({ "draft_adr_path": bad_path }),
            )
            .expect_err(&format!("invalid draft_adr_path `{bad_path}` must fail"));
            assert_eq!(err_code, JSONRPC_INVALID_PARAMS);
        }

        // `cortex-consolidate-review` frames `cortex consolidate` as human `/dev/tty` handoff
        // and surfaces rule-enforcement link diagnostics.
        let cons = render_mcp_prompt("cortex-consolidate-review", &json!({})).unwrap();
        let ctext = cons["messages"][0]["content"]["text"].as_str().unwrap();
        assert!(ctext.contains("cortex adr health --json"));
        assert!(ctext.contains("RULE_DANGLING_ADR_LINK"));
        assert!(ctext.contains("/dev/tty"));
    }

    #[test]
    fn teach_rule_and_adr_prompts_cover_rule_lifecycle_depends_on_and_enforces() {
        let teach = render_mcp_prompt(
            "cortex-teach-rule",
            &json!({ "rule_title": "No raw SQL", "rule_body": "Use bound parameters." }),
        )
        .unwrap();
        let ttext = teach["messages"][0]["content"]["text"].as_str().unwrap();
        for tok in [
            "supersedes_uid",
            "polarity_hint",
            "cortex approve <MUTATION_ID> --sensitivity shareable",
            "sensitivity=local_only",
            "cortex export-rule <RULE_UID>",
            "Tier-1 write-denied",
            "replace the placeholder pattern",
            "enforces: [ADR-UID]",
            "cortex rules lint",
            "cortex policy reseal",
        ] {
            assert!(ttext.contains(tok), "cortex-teach-rule missing `{tok}`");
        }

        let draft = render_mcp_prompt("cortex-adr-draft", &json!({ "topic": "Auth" })).unwrap();
        let dtext = draft["messages"][0]["content"]["text"].as_str().unwrap();
        for tok in [
            "cortex adr new-id --template standard|lightweight",
            "depends_on:",
            "enforces: [ADR-UID]",
            "ADR_VERIFIED_BY_MISMATCH",
            "<= 8 KiB",
        ] {
            assert!(dtext.contains(tok), "cortex-adr-draft missing `{tok}`");
        }

        let rev = render_mcp_prompt(
            "cortex-adr-adversarial-review",
            &json!({ "draft_adr_path": "docs/adr/ADR-20261226-029805-example.md" }),
        )
        .unwrap();
        let rtext = rev["messages"][0]["content"]["text"].as_str().unwrap();
        assert!(rtext.contains("depends_on:"));
        assert!(rtext.contains("RULE_DANGLING_ADR_LINK"));
        assert!(rtext.contains("ADR_VERIFIED_BY_MISMATCH"));

        let steel = render_mcp_prompt(
            "cortex-steelman",
            &json!({ "decision_summary": "Switch auth token format" }),
        )
        .unwrap();
        let stext = steel["messages"][0]["content"]["text"].as_str().unwrap();
        let soc = render_mcp_prompt("cortex-socratic", &json!({ "concept": "RCU" })).unwrap();
        let soctext = soc["messages"][0]["content"]["text"].as_str().unwrap();
        let cons = render_mcp_prompt("cortex-consolidate-review", &json!({})).unwrap();
        let ctext = cons["messages"][0]["content"]["text"].as_str().unwrap();
        let manifest_json = mcp_prompts_manifest().to_string();

        // Zero internal audit tracking IDs across all 6 rendered prompts and manifest descriptions.
        for rendered in [ttext, dtext, rtext, stext, soctext, ctext, manifest_json.as_str()] {
            for forbidden in ["H8", "H11", "H12", "DF-01", "ADR-000"] {
                assert!(
                    !rendered.contains(forbidden),
                    "MCP prompt or manifest leaked internal ID `{forbidden}`"
                );
            }
        }
    }
}
