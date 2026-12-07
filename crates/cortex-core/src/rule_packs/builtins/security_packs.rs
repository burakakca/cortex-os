//! Built-in `security-basics` starter bundle: polyglot dynamic-eval/shell-injection AST rules,
//! bundled hardened `security-stride` critic cartridge, and `shareable` starter ADR (`ADR-0025` §3.1).

#![forbid(unsafe_code)]

use crate::critic::{CortexPack, parse_pack_str};
use crate::rule_packs::{
    PackAdrEntry, PackAstFixture, PackAstRule, RULE_PACK_SCHEMA_VERSION, RulePackManifest,
};

const SEC_EVAL_TS_YAML: &str = r#"id: "SEC-NO-DYNAMIC-EVAL-TS"
language: "TypeScript"
severity: "error"
message: "Dynamic code execution via eval() or new Function() is forbidden; use structured parsers."
files:
  - "**/*.ts"
  - "**/*.mts"
  - "**/*.cts"
  - "**/*.tsx"
rule:
  any:
    - pattern: "eval($$$ARGS)"
    - pattern: "new Function($$$ARGS)"
"#;

const SEC_EVAL_JS_YAML: &str = r#"id: "SEC-NO-DYNAMIC-EVAL-JS"
language: "JavaScript"
severity: "error"
message: "Dynamic code execution via eval() or new Function() is forbidden; use structured parsers."
files:
  - "**/*.js"
  - "**/*.mjs"
  - "**/*.cjs"
  - "**/*.jsx"
rule:
  any:
    - pattern: "eval($$$ARGS)"
    - pattern: "new Function($$$ARGS)"
"#;

const SEC_EXEC_PY_YAML: &str = r#"id: "SEC-NO-UNSAFE-EXEC-PY"
language: "Python"
severity: "error"
message: "Dynamic eval()/exec() and subprocess shell=True execution are forbidden; pass explicit argv lists."
files:
  - "**/*.py"
  - "**/*.pyi"
rule:
  any:
    - pattern: "eval($$$ARGS)"
    - pattern: "exec($$$ARGS)"
    - all:
        - any:
            - pattern: "subprocess.run($$$ARGS)"
            - pattern: "subprocess.Popen($$$ARGS)"
            - pattern: "subprocess.call($$$ARGS)"
            - pattern: "subprocess.check_call($$$ARGS)"
            - pattern: "subprocess.check_output($$$ARGS)"
        - has:
            pattern:
              context: "f(shell=True)"
              selector: "keyword_argument"
            stopBy: "end"
"#;

const SECURITY_STRIDE_PACK_JSON: &str = r#"{
  "schema_version": "3.3.0",
  "pack_id": "security-stride",
  "version": "3.3.0",
  "title": "STRIDE AppSec, Zero-Trust Session & Filesystem Isolation Cartridge",
  "description": "3-Hop adversarial threat modeling for multi-tenant BOLA, parameterized SQL boundaries, OIDC/mTLS auth, and symlink-safe OS sandboxes.",
  "priority": 100,
  "domain_tags": [
    "security", "stride", "auth", "authentication", "authorization",
    "bola", "sql-injection", "multi-tenant", "privacy", "cryptographic",
    "compliance", "oidc", "mtls", "symlink", "sandbox"
  ],
  "guardian_domains": [
    "Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance"
  ],
  "path_globs": [
    "auth/**", "**/auth/**", "security/**", "**/security/**",
    "crypto/**", "iam/**", "session/**", "oauth/**", "oidc/**",
    "middleware/**", "permissions/**"
  ],
  "symbol_keywords": [
    "verify_session", "require_auth", "tenant_id", "raw_sql",
    "rawSqlQuery", "jwt", "oidc", "hmac", "ws_cap_token",
    "canonicalize", "o_nofollow"
  ],
  "axiom_refs": ["AX-001", "AX-002"],
  "blind_spots": [
    "Verify tenant_id is read solely from verified session claims, never from request body/headers (BOLA).",
    "Verify symlink ancestor resolution and O_NOFOLLOW on every workspace/transcript file descriptor.",
    "Verify zero dynamic SQL string concatenation across auth and payment boundaries."
  ],
  "hop_templates": [
    {
      "id": "STRIDE-001",
      "title": "Client-Controlled Tenant Identifier (BOLA / Cross-Tenant Escalation)",
      "severity": "critical",
      "match_path_globs": ["auth/**", "**/auth/**", "session/**", "middleware/**", "iam/**"],
      "match_keywords": ["tenant_id", "x-tenant-id", "req.body.tenant", "query.tenant", "bola"],
      "match_symbols": ["verify_session", "require_auth", "tenant_id", "extract_tenant"],
      "hop_1_trigger": "Request handler or RPC entrypoint reads tenant_id from unverified client headers, query params, or JSON body instead of the verified session token.",
      "hop_2_propagation": "Downstream repository or cache lookup binds the attacker-supplied tenant_id directly into row filtering or key construction.",
      "hop_3_blast_radius": "Authenticated user in Tenant A reads or mutates confidential records belonging to Tenant B across multi-tenant boundaries (BOLA).",
      "falsifiable_if": "Every handler derives tenant_id exclusively from a cryptographically verified OIDC/session claim and enforces single-stage SQL JOIN namespace filtering.",
      "confidence": 0.92,
      "axiom_refs": ["AX-002"]
    },
    {
      "id": "STRIDE-002",
      "title": "Unparameterized SQL Concatenation on Auth or Payment Boundary",
      "severity": "critical",
      "match_path_globs": ["auth/**", "**/auth/**", "security/**", "billing/**", "db/**"],
      "match_keywords": ["raw_sql", "format!(", "select ", "where ", "sql_concat"],
      "match_symbols": ["rawSqlQuery", "execute_raw", "format_sql", "verify_credentials"],
      "hop_1_trigger": "Untrusted string input reaches dynamic SQL string interpolation or concatenation inside an authentication or payment code path.",
      "hop_2_propagation": "Crafted payload breaks out of SQL literal context or injects boolean/FTS5 operators bypassing row predicates.",
      "hop_3_blast_radius": "Full authentication bypass, credential disclosure, or unauthorized ledger mutation in the primary database.",
      "falsifiable_if": "All SQL statements use compile-time or driver-level bound parameters (?1 / $1) with zero string interpolation of caller inputs.",
      "confidence": 0.95,
      "axiom_refs": ["AX-001"]
    },
    {
      "id": "STRIDE-003",
      "title": "Symlink Traversal or TOCTOU File Open on Privileged Boundary",
      "severity": "high",
      "match_path_globs": ["auth/**", "security/**", "ipc/**", "profiles/**", "scripts/**"],
      "match_keywords": ["symlink", "canonicalize", "o_nofollow", "sandbox", "ws_cap_token"],
      "match_symbols": ["open_verified", "validate_scip_relative_path", "resolve_cortex_git_token_path"],
      "hop_1_trigger": "Filesystem loader opens a workspace, transcript, or SCIP path without rejecting '..' segments or setting O_NOFOLLOW.",
      "hop_2_propagation": "Local symlink swap between path check and open redirects the descriptor to ~/.ssh, ~/.aws, or ~/.cortex secrets.",
      "hop_3_blast_radius": "Host credentials or capability tokens are exfiltrated into build artifacts, transcripts, or untrusted subagent outputs.",
      "falsifiable_if": "Target path rejects '..' lexically, ancestor directories are checked via symlink_metadata, and leaf open enforces O_NOFOLLOW | O_NONBLOCK with fstat UID verification.",
      "confidence": 0.88,
      "axiom_refs": ["AX-002"]
    }
  ],
  "critic_rules": [
    {
      "id": "STRIDE-001",
      "title": "Client-Controlled Tenant Identifier (BOLA / Cross-Tenant Escalation)",
      "severity": "critical",
      "match_path_globs": ["auth/**", "**/auth/**", "session/**", "middleware/**", "iam/**"],
      "match_keywords": ["tenant_id", "x-tenant-id", "req.body.tenant", "query.tenant", "bola"],
      "match_symbols": ["verify_session", "require_auth", "tenant_id", "extract_tenant"],
      "hop_1_trigger": "Request handler or RPC entrypoint reads tenant_id from unverified client headers, query params, or JSON body instead of the verified session token.",
      "hop_2_propagation": "Downstream repository or cache lookup binds the attacker-supplied tenant_id directly into row filtering or key construction.",
      "hop_3_blast_radius": "Authenticated user in Tenant A reads or mutates confidential records belonging to Tenant B across multi-tenant boundaries (BOLA).",
      "falsifiable_if": "Every handler derives tenant_id exclusively from a cryptographically verified OIDC/session claim and enforces single-stage SQL JOIN namespace filtering.",
      "confidence": 0.92,
      "axiom_refs": ["AX-002"]
    },
    {
      "id": "STRIDE-002",
      "title": "Unparameterized SQL Concatenation on Auth or Payment Boundary",
      "severity": "critical",
      "match_path_globs": ["auth/**", "**/auth/**", "security/**", "billing/**", "db/**"],
      "match_keywords": ["raw_sql", "format!(", "select ", "where ", "sql_concat"],
      "match_symbols": ["rawSqlQuery", "execute_raw", "format_sql", "verify_credentials"],
      "hop_1_trigger": "Untrusted string input reaches dynamic SQL string interpolation or concatenation inside an authentication or payment code path.",
      "hop_2_propagation": "Crafted payload breaks out of SQL literal context or injects boolean/FTS5 operators bypassing row predicates.",
      "hop_3_blast_radius": "Full authentication bypass, credential disclosure, or unauthorized ledger mutation in the primary database.",
      "falsifiable_if": "All SQL statements use compile-time or driver-level bound parameters (?1 / $1) with zero string interpolation of caller inputs.",
      "confidence": 0.95,
      "axiom_refs": ["AX-001"]
    },
    {
      "id": "STRIDE-003",
      "title": "Symlink Traversal or TOCTOU File Open on Privileged Boundary",
      "severity": "high",
      "match_path_globs": ["auth/**", "security/**", "ipc/**", "profiles/**", "scripts/**"],
      "match_keywords": ["symlink", "canonicalize", "o_nofollow", "sandbox", "ws_cap_token"],
      "match_symbols": ["open_verified", "validate_scip_relative_path", "resolve_cortex_git_token_path"],
      "hop_1_trigger": "Filesystem loader opens a workspace, transcript, or SCIP path without rejecting '..' segments or setting O_NOFOLLOW.",
      "hop_2_propagation": "Local symlink swap between path check and open redirects the descriptor to ~/.ssh, ~/.aws, or ~/.cortex secrets.",
      "hop_3_blast_radius": "Host credentials or capability tokens are exfiltrated into build artifacts, transcripts, or untrusted subagent outputs.",
      "falsifiable_if": "Target path rejects '..' lexically, ancestor directories are checked via symlink_metadata, and leaf open enforces O_NOFOLLOW | O_NONBLOCK with fstat UID verification.",
      "confidence": 0.88,
      "axiom_refs": ["AX-002"]
    }
  ],
  "blake3": "ac2688634d57bbf3ae4d2b8b983a24d322d2d33ab34003a7f38c6d5c78c337ab"
}"#;

const SECURITY_BASICS_ADR_MD: &str = r#"---
uid: ADR-PACK-SEC-001
title: "Ban Dynamic Code Evaluation, Shell Injection, and Unverified Tenant Scope"
node_type: DECISION
reversibility: two_way_door
epistemic_status: PROVISIONAL
sensitivity: shareable
risk_tags:
  - security
  - appsec
---

# ADR-PACK-SEC-001: Ban Dynamic Code Evaluation, Shell Injection, and Unverified Tenant Scope

## Context

Dynamic string evaluation (`eval`, `new Function`, Python `exec`) and shell-interpreted subprocess calls (`shell=True`) turn minor validation bugs into arbitrary remote code execution. Simultaneously, multi-tenant services require continuous STRIDE review across authentication and filesystem boundaries.

## Decision

Forbid `eval`/`new Function` in TypeScript/JavaScript and `eval`/`exec`/`subprocess.*(..., shell=True)` in Python via deterministic Tier-1 AST rules, paired with the `security-stride` critic cartridge for BOLA, SQL, and symlink-isolation reviews.

## Alternatives Considered

1. **Runtime WAF Filtering Only:** Rejected because perimeter filters cannot reliably distinguish benign payloads from language-specific injection sinks deep inside application code.
2. **Allowing `shell=True` With Manual Escaping:** Rejected because argument-array execution (`shell=False`) eliminates shell metacharacter parsing entirely.

## Consequences

- Callers must parse structured inputs with `JSON.parse` / `ast.literal_eval` and invoke child processes via explicit argv arrays.
- Authentication, IAM, and sandbox PRs automatically surface STRIDE 3-hop blind spots during `critic` and `steelman` reviews.

## Steelman Coverage

- **Legitimate scripting tools:** Any isolated DSL interpreter must use an explicit AST evaluator rather than host-language `eval`/`exec`.
"#;

fn builtin_security_stride_cartridge() -> CortexPack {
    parse_pack_str(SECURITY_STRIDE_PACK_JSON, "security-stride.pack", true)
        .expect("builtin security-stride.pack must verify cleanly")
}

pub(super) fn build_security_basics_pack() -> RulePackManifest {
    RulePackManifest {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: "security-basics".to_string(),
        version: "1.1.0".to_string(),
        description: "Baseline AppSec bundle banning dynamic eval/exec and Python shell=True, bundled with the security-stride critic cartridge and starter ADR.".to_string(),
        tags: vec![
            "security".to_string(),
            "appsec".to_string(),
            "stride".to_string(),
            "owasp".to_string(),
        ],
        signer_id: None,
        signature: None,
        rules: vec![
            PackAstRule {
                id: "SEC-NO-DYNAMIC-EVAL-TS".to_string(),
                language: "TypeScript".to_string(),
                yaml: SEC_EVAL_TS_YAML.to_string(),
                must_catch: vec![
                    PackAstFixture {
                        path: "src/eval_bad.ts".to_string(),
                        content: "export function compute(expr: string) { return eval(expr); }\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/Widget.tsx".to_string(),
                        content: "export function Widget({ body }: { body: string }) {\n  const fn = new Function(\"x\", body);\n  return <div>{String(fn(1))}</div>;\n}\n".to_string(),
                    },
                ],
                must_pass: vec![
                    PackAstFixture {
                        path: "src/safe.ts".to_string(),
                        content: "export function parse(raw: string) { return JSON.parse(raw); }\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/SafeWidget.tsx".to_string(),
                        content: "export function SafeWidget({ label }: { label: string }) {\n  return <span>{label}</span>;\n}\n".to_string(),
                    },
                ],
            },
            PackAstRule {
                id: "SEC-NO-DYNAMIC-EVAL-JS".to_string(),
                language: "JavaScript".to_string(),
                yaml: SEC_EVAL_JS_YAML.to_string(),
                must_catch: vec![
                    PackAstFixture {
                        path: "src/eval_bad.js".to_string(),
                        content: "export function compute(expr) { return eval(expr); }\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/Card.jsx".to_string(),
                        content: "export function Card({ code }) {\n  const fn = new Function(code);\n  return <div>{fn()}</div>;\n}\n".to_string(),
                    },
                ],
                must_pass: vec![PackAstFixture {
                    path: "src/safe.js".to_string(),
                    content: "export function parse(raw) { return JSON.parse(raw); }\n".to_string(),
                }],
            },
            PackAstRule {
                id: "SEC-NO-UNSAFE-EXEC-PY".to_string(),
                language: "Python".to_string(),
                yaml: SEC_EXEC_PY_YAML.to_string(),
                must_catch: vec![
                    PackAstFixture {
                        path: "src/eval_bad.py".to_string(),
                        content: "def run_eval(expr):\n    return eval(expr)\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/exec_bad.py".to_string(),
                        content: "def run_exec(code):\n    exec(code)\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/shell_bad.py".to_string(),
                        content: "import subprocess\ndef run_cmd(cmd):\n    return subprocess.run(cmd, shell=True)\n".to_string(),
                    },
                ],
                must_pass: vec![PackAstFixture {
                    path: "src/safe.py".to_string(),
                    content: "import ast, subprocess\ndef run_safe(args):\n    return subprocess.run(args, shell=False, check=True)\ndef parse_safe(raw):\n    return ast.literal_eval(raw)\n".to_string(),
                }],
            },
        ],
        adrs: vec![PackAdrEntry {
            uid: "ADR-PACK-SEC-001".to_string(),
            filename: "ADR-PACK-SEC-001.md".to_string(),
            markdown: SECURITY_BASICS_ADR_MD.to_string(),
        }],
        critic_packs: vec![builtin_security_stride_cartridge()],
    }
}
