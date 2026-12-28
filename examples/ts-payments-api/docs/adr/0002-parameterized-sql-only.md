---
uid: ADR-0002
title: "Require parameterized SQL queries across all database access"
node_type: DECISION
reversibility: one_way_door
sensitivity: public
status: accepted
date: 2026-12-28
valid_from: 2026-12-28
review_horizon_days: 180
path_globs:
  - "src/db.ts"
  - "src/idempotency.ts"
  - "src/ledger.ts"
risk_tags:
  - security
  - database
  - one_way_door
---

# ADR-0002: Require Parameterized SQL Queries Across All Database Access

## Context

Payment endpoints accept untrusted identifiers such as customer IDs, idempotency keys, and external webhook event IDs. Interpolating request inputs into SQL strings exposes the ledger database to SQL injection and query-plan cache thrashing.

## Decision

- Every call to `db.query(...)` and `db.execute(...)` in `src/db.ts`, `src/idempotency.ts`, and `src/ledger.ts` MUST pass a static SQL literal with positional placeholders (`$1`, `$2`, ...) and a separate parameter array.
- String concatenation (`+`) and template-literal interpolation (`${...}`) inside SQL query arguments are forbidden and enforced in CI by rule `NO-RAW-SQL-INTERPOLATION`.

## Alternatives Considered

1. **Manual SQL escaping helper:** Rejected — error-prone under edge-case encodings and bypassable whenever a caller forgets to wrap a field.
2. **ORM-only restriction:** Rejected — explicit parameterized SQL keeps ledger locking and transaction isolation transparent.

## Consequences

All SQL statements remain statically analyzable and immune to value injection. Any interpolated SQL query introduced in a pull request fails CI with attribution to `ADR-0002`.

## Steelman Coverage

| Blind Spot | Mitigation |
| :--- | :--- |
| **Dynamic sort columns or table names** | Restrict dynamic identifiers to closed compile-time allowlist maps selecting fixed static SQL constants. |
| **Bulk inserts** | Use PostgreSQL array parameters (`ANY($1)`) or `UNNEST($1::text[], $2::bigint[])` instead of concatenated value lists. |
