//! Built-in `sql-injection-guard` starter bundle: exact 5 hardened polyglot raw-SQL AST rules
//! (`TS/TSX`, `JS/JSX`, `Rust`, `Python`, `Go`), positive/negative acceptance fixtures, and a
//! `shareable` starter ADR (`ADR-0025` §3.1).

#![forbid(unsafe_code)]

use crate::rule_packs::{
    PackAdrEntry, PackAstFixture, PackAstRule, RULE_PACK_SCHEMA_VERSION, RulePackManifest,
};

const RAW_SQL_TS_YAML: &str = r#"id: "AX-001-RAW-SQL-TS"
language: "TypeScript"
severity: "error"
message: "AX-001 violation: Raw SQL string concatenation or template interpolation is forbidden; use bound parameters."
files:
  - "**/*.ts"
  - "**/*.mts"
  - "**/*.cts"
  - "**/*.tsx"
rule:
  any:
    - pattern: "rawSqlQuery($$$ARGS)"
    - pattern: "query_raw($$$ARGS)"
    - pattern: "$CLIENT.$queryRawUnsafe($$$ARGS)"
    - pattern: "$CLIENT.$executeRawUnsafe($$$ARGS)"
    - pattern: "$DB.query($SQL)"
    - pattern: "$DB.query($SQL, $$$PARAMS)"
    - pattern: "$DB.execute($SQL)"
    - pattern: "$DB.execute($SQL, $$$PARAMS)"
constraints:
  SQL:
    any:
      - pattern: "$LHS + $RHS"
      - has:
          pattern: "$LHS + $RHS"
          stopBy: "end"
      - kind: "template_substitution"
      - has:
          kind: "template_substitution"
          stopBy: "end"
"#;

const RAW_SQL_JS_YAML: &str = r#"id: "AX-001-RAW-SQL-JS"
language: "JavaScript"
severity: "error"
message: "AX-001 violation: Raw SQL string concatenation or template interpolation is forbidden; use bound parameters."
files:
  - "**/*.js"
  - "**/*.mjs"
  - "**/*.cjs"
  - "**/*.jsx"
rule:
  any:
    - pattern: "rawSqlQuery($$$ARGS)"
    - pattern: "query_raw($$$ARGS)"
    - pattern: "$CLIENT.$queryRawUnsafe($$$ARGS)"
    - pattern: "$CLIENT.$executeRawUnsafe($$$ARGS)"
    - pattern: "$DB.query($SQL)"
    - pattern: "$DB.query($SQL, $$$PARAMS)"
    - pattern: "$DB.execute($SQL)"
    - pattern: "$DB.execute($SQL, $$$PARAMS)"
constraints:
  SQL:
    any:
      - pattern: "$LHS + $RHS"
      - has:
          pattern: "$LHS + $RHS"
          stopBy: "end"
      - kind: "template_substitution"
      - has:
          kind: "template_substitution"
          stopBy: "end"
"#;

const RAW_SQL_RS_YAML: &str = r#"id: "AX-001-RAW-SQL-RS"
language: "Rust"
severity: "error"
message: "AX-001 violation: Formatted or concatenated raw SQL string is forbidden; use bound SQLite/SQLx parameters."
files:
  - "**/*.rs"
rule:
  any:
    - pattern: "raw_sql_query($$$ARGS)"
    - pattern: "query_raw($$$ARGS)"
    - pattern: "sqlx::raw_sql($SQL)"
    - pattern: "sqlx::query($SQL)"
    - pattern: "sqlx::query_with($SQL, $$$ARGS)"
    - pattern: "sqlx::query_as($SQL)"
    - pattern: "sqlx::query_as::<$$$TY>($SQL)"
    - pattern: "sqlx::query_scalar($SQL)"
    - pattern: "sqlx::query_scalar::<$$$TY>($SQL)"
    - pattern: "$DB.execute($SQL, $$$PARAMS)"
    - pattern: "$DB.query_row($SQL, $$$PARAMS)"
    - pattern: "$DB.query_map($SQL, $$$PARAMS)"
constraints:
  SQL:
    any:
      - pattern: "format!($$$FMT)"
      - has:
          pattern: "format!($$$FMT)"
          stopBy: "end"
      - pattern: "$LHS + $RHS"
      - has:
          pattern: "$LHS + $RHS"
          stopBy: "end"
"#;

const RAW_SQL_PY_YAML: &str = r#"id: "AX-001-RAW-SQL-PY"
language: "Python"
severity: "error"
message: "AX-001 violation: Raw SQL concatenation, %, .format(), or f-string interpolation is forbidden; use parameterized queries."
files:
  - "**/*.py"
  - "**/*.pyi"
rule:
  any:
    - pattern: "raw_sql_query($$$ARGS)"
    - pattern: "query_raw($$$ARGS)"
    - pattern: "$CUR.execute($SQL)"
    - pattern: "$CUR.execute($SQL, $$$PARAMS)"
    - pattern: "$CUR.executemany($SQL)"
    - pattern: "$CUR.executemany($SQL, $$$PARAMS)"
    - pattern: "$CUR.executescript($SQL)"
constraints:
  SQL:
    any:
      - pattern: "$LHS + $RHS"
      - has:
          pattern: "$LHS + $RHS"
          stopBy: "end"
      - pattern: "$LHS % $RHS"
      - has:
          pattern: "$LHS % $RHS"
          stopBy: "end"
      - pattern: "$TPL.format($$$FMT_ARGS)"
      - has:
          pattern: "$TPL.format($$$FMT_ARGS)"
          stopBy: "end"
      - kind: "interpolation"
      - has:
          kind: "interpolation"
          stopBy: "end"
"#;

const RAW_SQL_GO_YAML: &str = r#"id: "AX-001-RAW-SQL-GO"
language: "Go"
severity: "error"
message: "AX-001 violation: Formatted or concatenated raw SQL string is forbidden; use parameterized database/sql placeholders."
files:
  - "**/*.go"
rule:
  any:
    - pattern:
        context: "func _() { rawSqlQuery($$$ARGS) }"
        selector: "call_expression"
    - pattern:
        context: "func _() { raw_sql_query($$$ARGS) }"
        selector: "call_expression"
    - pattern:
        context: "func _() { $DB.Query($SQL) }"
        selector: "call_expression"
    - pattern:
        context: "func _() { $DB.Query($SQL, $$$ARGS) }"
        selector: "call_expression"
    - pattern:
        context: "func _() { $DB.QueryRow($SQL) }"
        selector: "call_expression"
    - pattern:
        context: "func _() { $DB.QueryRow($SQL, $$$ARGS) }"
        selector: "call_expression"
    - pattern:
        context: "func _() { $DB.Exec($SQL) }"
        selector: "call_expression"
    - pattern:
        context: "func _() { $DB.Exec($SQL, $$$ARGS) }"
        selector: "call_expression"
    - pattern:
        context: "func _() { $DB.QueryContext($CTX, $SQL) }"
        selector: "call_expression"
    - pattern:
        context: "func _() { $DB.QueryContext($CTX, $SQL, $$$ARGS) }"
        selector: "call_expression"
    - pattern:
        context: "func _() { $DB.QueryRowContext($CTX, $SQL) }"
        selector: "call_expression"
    - pattern:
        context: "func _() { $DB.QueryRowContext($CTX, $SQL, $$$ARGS) }"
        selector: "call_expression"
    - pattern:
        context: "func _() { $DB.ExecContext($CTX, $SQL) }"
        selector: "call_expression"
    - pattern:
        context: "func _() { $DB.ExecContext($CTX, $SQL, $$$ARGS) }"
        selector: "call_expression"
constraints:
  SQL:
    any:
      - pattern:
          context: "func _() { fmt.Sprintf($$$FMT) }"
          selector: "call_expression"
      - has:
          pattern:
            context: "func _() { fmt.Sprintf($$$FMT) }"
            selector: "call_expression"
          stopBy: "end"
      - pattern: "$LHS + $RHS"
      - has:
          pattern: "$LHS + $RHS"
          stopBy: "end"
"#;

const SQL_GUARD_ADR_MD: &str = r#"---
uid: ADR-PACK-SQL-001
title: "Mandatory Parameterized SQL Boundaries Across Polyglot Services"
node_type: DECISION
reversibility: two_way_door
epistemic_status: PROVISIONAL
sensitivity: shareable
risk_tags:
  - security
  - sql-injection
---

# ADR-PACK-SQL-001: Mandatory Parameterized SQL Boundaries Across Polyglot Services

## Context

Dynamic SQL string concatenation, template literals, `format!`, f-strings, and `fmt.Sprintf` allow untrusted request inputs to break out of SQL literal context and bypass authentication, authorization, or tenant isolation boundaries.

## Decision

All database queries in TypeScript/TSX, JavaScript/JSX, Rust, Python, and Go MUST pass static SQL statements with driver-level bound parameters (`$1`, `?1`, `%s`). Dynamic SQL interpolation and unsafe raw query entrypoints are blocked deterministically by Tier-1 AST rules (`AX-001-RAW-SQL-{TS,JS,RS,PY,GO}`).

## Alternatives Considered

1. **Manual Code Review Only:** Rejected because string interpolation regressions frequently slip into helper functions and rapid refactors.
2. **Regex Pre-Commit Scanning:** Rejected because regexes produce false positives on safe bound parameter expressions such as Rust `params![format!(...)]` while missing multi-line AST expressions.

## Consequences

- Every PR touching TS/TSX, JS/JSX, Rust, Python, or Go data access code is verified deterministically in-process with zero runtime overhead.
- Legitimate dynamic identifiers (such as allowlisted column sorting) must map through an explicit static enum or match table rather than interpolating caller strings.

## Steelman Coverage

- **False-positive risk on safe bound arguments:** Constrained solely to the `$SQL` statement argument so bound value formatting (e.g., `params![format!(...)]`) passes cleanly.
"#;

pub(super) fn build_sql_injection_guard_pack() -> RulePackManifest {
    RulePackManifest {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: "sql-injection-guard".to_string(),
        version: "1.1.0".to_string(),
        description: "Hardened polyglot raw-SQL injection AST guard covering TypeScript/TSX, JavaScript/JSX, Rust, Python, and Go with starter ADR.".to_string(),
        tags: vec![
            "security".to_string(),
            "sql-injection".to_string(),
            "polyglot".to_string(),
            "owasp-a03".to_string(),
        ],
        signer_id: None,
        signature: None,
        rules: vec![
            PackAstRule {
                id: "AX-001-RAW-SQL-TS".to_string(),
                language: "TypeScript".to_string(),
                yaml: RAW_SQL_TS_YAML.to_string(),
                must_catch: vec![
                    PackAstFixture {
                        path: "src/users/repo.ts".to_string(),
                        content: "export async function findUser(db: any, email: string) {\n  return await db.query(`SELECT * FROM users WHERE email = '${email}'`);\n}\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/components/OrdersWidget.tsx".to_string(),
                        content: "export function OrdersWidget({ db, id }: { db: any; id: string }) {\n  const run = () => db.query(\"SELECT * FROM orders WHERE id = \" + id);\n  return <button onClick={run}>Load</button>;\n}\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/prisma/unsafe.ts".to_string(),
                        content: "export function rawLookup(client: any, id: string) {\n  return client.$queryRawUnsafe(\"SELECT * FROM users WHERE id = \" + id);\n}\n".to_string(),
                    },
                ],
                must_pass: vec![
                    PackAstFixture {
                        path: "src/users/safe.ts".to_string(),
                        content: "export async function findUserSafe(db: any, email: string) {\n  return await db.query(\"SELECT * FROM users WHERE email = $1\", [email]);\n}\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/components/SafeOrdersWidget.tsx".to_string(),
                        content: "export function SafeOrdersWidget({ db, id }: { db: any; id: string }) {\n  const run = () => db.query(\"SELECT * FROM orders WHERE id = $1\", [id]);\n  return <button onClick={run}>{`Order ${id}`}</button>;\n}\n".to_string(),
                    },
                ],
            },
            PackAstRule {
                id: "AX-001-RAW-SQL-JS".to_string(),
                language: "JavaScript".to_string(),
                yaml: RAW_SQL_JS_YAML.to_string(),
                must_catch: vec![
                    PackAstFixture {
                        path: "src/repo.js".to_string(),
                        content: "export function deleteSession(db, sid) {\n  return db.execute(\"DELETE FROM sessions WHERE id = \" + sid);\n}\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/components/LegacyCard.jsx".to_string(),
                        content: "export function LegacyCard({ db, uid }) {\n  const load = () => db.query(`SELECT * FROM cards WHERE user = '${uid}'`);\n  return <div onClick={load}>Card</div>;\n}\n".to_string(),
                    },
                ],
                must_pass: vec![
                    PackAstFixture {
                        path: "src/safe.js".to_string(),
                        content: "export function deleteSessionSafe(db, sid) {\n  return db.execute(\"DELETE FROM sessions WHERE id = ?\", [sid]);\n}\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/components/SafeCard.jsx".to_string(),
                        content: "export function SafeCard({ db, uid }) {\n  const load = () => db.query(\"SELECT * FROM cards WHERE user = $1\", [uid]);\n  return <div onClick={load}>{`User ${uid}`}</div>;\n}\n".to_string(),
                    },
                ],
            },
            PackAstRule {
                id: "AX-001-RAW-SQL-RS".to_string(),
                language: "Rust".to_string(),
                yaml: RAW_SQL_RS_YAML.to_string(),
                must_catch: vec![
                    PackAstFixture {
                        path: "src/db_ops.rs".to_string(),
                        content: "pub fn delete_orders(conn: &Connection, tenant: &str) {\n    let _ = conn.execute(&format!(\"DELETE FROM orders WHERE tenant = '{tenant}'\"), []);\n}\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/sqlx_direct.rs".to_string(),
                        content: "pub fn fetch_user(id: &str) {\n    let _ = sqlx::query(format!(\"SELECT * FROM users WHERE id = '{id}'\"));\n}\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/sqlx_scalar.rs".to_string(),
                        content: "pub fn count_user(id: &str) {\n    let _ = sqlx::query_scalar::<i64>(&format!(\"SELECT count(*) FROM users WHERE id = '{id}'\"));\n}\n".to_string(),
                    },
                ],
                must_pass: vec![
                    PackAstFixture {
                        path: "src/safe_db.rs".to_string(),
                        content: "pub fn insert_audit_safe(conn: &Connection, id: &str) {\n    let _ = conn.execute(\"INSERT INTO logs (msg) VALUES (?1)\", params![format!(\"user={id}\")]);\n}\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/sqlx_safe.rs".to_string(),
                        content: "pub fn fetch_user_safe(id: &str) {\n    let _ = sqlx::query(\"SELECT * FROM users WHERE id = $1\").bind(id);\n}\n".to_string(),
                    },
                ],
            },
            PackAstRule {
                id: "AX-001-RAW-SQL-PY".to_string(),
                language: "Python".to_string(),
                yaml: RAW_SQL_PY_YAML.to_string(),
                must_catch: vec![
                    PackAstFixture {
                        path: "src/repo.py".to_string(),
                        content: "def load_account(cur, user_id):\n    return cur.execute(f\"SELECT id FROM accounts WHERE id = {user_id}\")\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/percent.py".to_string(),
                        content: "def load_by_name(cur, name):\n    return cur.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)\n".to_string(),
                    },
                    PackAstFixture {
                        path: "src/format_sql.py".to_string(),
                        content: "def load_by_id(cur, uid):\n    return cur.execute(\"SELECT * FROM users WHERE id = {}\".format(uid))\n".to_string(),
                    },
                ],
                must_pass: vec![PackAstFixture {
                    path: "src/safe.py".to_string(),
                    content: "def load_account_safe(cur, user_id):\n    return cur.execute(\"SELECT id FROM accounts WHERE id = %s\", (user_id,))\n".to_string(),
                }],
            },
            PackAstRule {
                id: "AX-001-RAW-SQL-GO".to_string(),
                language: "Go".to_string(),
                yaml: RAW_SQL_GO_YAML.to_string(),
                must_catch: vec![
                    PackAstFixture {
                        path: "pkg/repo.go".to_string(),
                        content: "package repo\nimport \"fmt\"\nfunc FindUser(db DB, email string) {\n    _, _ = db.Query(fmt.Sprintf(\"SELECT * FROM users WHERE email = '%s'\", email))\n}\n".to_string(),
                    },
                    PackAstFixture {
                        path: "pkg/delete.go".to_string(),
                        content: "package repo\nfunc DeleteUser(db DB, id string) {\n    _, _ = db.Exec(\"DELETE FROM users WHERE id = \" + id)\n}\n".to_string(),
                    },
                ],
                must_pass: vec![PackAstFixture {
                    path: "pkg/safe.go".to_string(),
                    content: "package repo\nfunc FindUserSafe(db DB, email string) {\n    _, _ = db.Query(\"SELECT * FROM users WHERE email = $1\", email)\n}\n".to_string(),
                }],
            },
        ],
        adrs: vec![PackAdrEntry {
            uid: "ADR-PACK-SQL-001".to_string(),
            filename: "ADR-PACK-SQL-001.md".to_string(),
            markdown: SQL_GUARD_ADR_MD.to_string(),
        }],
        critic_packs: Vec::new(),
    }
}
