# CORTEX-OS x Google Antigravity (`agy` CLI / IDE / 2.0) — Hands-On Demo & Reproduction Guide

- **Document Scope:** End-to-End Multi-Tenant `checkout-api` Lab Exercising Google Antigravity (`agy` CLI / IDE / 2.0), 5-Tool `+0 MB` Exocortex MCP Bridge, `PreInvocation` / `PreToolUse` / `Stop` Hooks, Scoped Access Grants, `U-Gate` v2 & `cortex_teach_rule`, 4-Tier Path Protection, `ci-check`, `critic`, `orchestrate`, `cortex upgrade --restart-service`, and `cortex doctor`
- **Version & Schema SSOT:** See [Versioning & Release Architecture](./versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).
- **Navigation:** [Home (`README.md`)](../README.md) · [Product Overview](./product-overview-and-getting-started.md) · [Integrations & Isolation](./integrations-and-isolation.md) · [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) · [Security Hardening](./security-hardening-and-trust-boundaries.md) · [Features & CLI Reference](./features-and-cli-guide.md)

This guide is a step-by-step engineering lab where you build a realistic multi-tenant TypeScript microservice (**`checkout-api`**) inside an empty directory and exercise every layer of **CORTEX-OS** end-to-end.

> [!IMPORTANT]
> **Platform Alignment (Google Antigravity & June 18, 2026 Consumer Gemini CLI Retirement):**
> - **Google Antigravity (`agy` CLI · Antigravity IDE · Antigravity 2.0 — powered by Gemini models)** is the unified first-class Google platform (`--target antigravity` or `--target all`). `agy` discovers native MCP tools (`/mcp`) and lifecycle hooks from **`.agents/plugins/cortex-os/{plugin.json, mcp_config.json, hooks.json, rules/AGENTS.md, skills/}`**—not `.gemini/settings.json`.
> - **Consumer Gemini CLI retired on June 18, 2026.** Classic enterprise and Vertex AI setups remain supported via isolated **`--target gemini-legacy`** (excluded from `--target all`).
> - This lab uses **`agy` CLI + native `/mcp` discovery** as its primary interactive path, with deterministic protocol verification commands alongside every experiment.

Each experiment provides two complementary verification paths:
1. **Live `agy` CLI Interaction (Native `/mcp` Tools):** Natural-language prompts inside an interactive `agy` session demonstrating `PreInvocation`, `PreToolUse`, `Stop`, and the `+0 MB` Exocortex MCP tools.
2. **Deterministic Terminal Verification:** Direct JSON-RPC / `stdin` commands sent to `cortex` in milliseconds without consuming model quota.

---

## Lab Architecture & Experiment Map

```mermaid
flowchart TD
    subgraph DevEnv["Developer Workstation (~/cortex-antigravity-demo)"]
        USER["Engineer (Terminal 1 & Terminal 2)"]
        AGY["Google Antigravity CLI: agy (.agents/plugins/cortex-os)"]
        OTHER["Other Harnesses: claude / cursor / opencode / pi (or gemini-legacy)"]
    end

    subgraph HooksAndMcp["Lifecycle Hooks & +0 MB MCP Bridge"]
        PI["PreInvocation (5s) -> cortex hook-agy pre-invocation"]
        PTU["PreToolUse (5s) -> cortex hook-agy pre-tool-use (4-Tier + Grants)"]
        STP["Stop (20s) -> cortex hook-agy stop (HEAD Receipts + Tier 1)"]
        MCP["cortex mcp-stdio (/mcp: cortex-os, 6 tools, cloud_llm default)"]
    end

    subgraph Daemon["Terminal 1: cortex serve / cortex service (0600 UDS + RCU + Dual-SQLite)"]
        UDS["daemon.sock (EUID Check + ws_cap.token)"]
        MEM["Hybrid Memory (1200-tok TR/EN BPE + Delta Dedup + RRF k=60)"]
        EXO["Exocortex (steelman / socratic / teach_rule / request_access + constitution.yaml)"]
        GRANTS["$CORTEX_HOME/grants/ (BLAKE3_keyed MAC + HEAD Receipts)"]
        UG["Language-Agnostic U-Gate v2 (E5 DecisionHead + shadow_rule_candidates)"]
    end

    subgraph Gates["Stateless PR, Critic, Upgrade & Orchestration Gates"]
        CI["cortex ci-check --tier 1 (grant-blind, EXIT 0 / 1 / 78 / 79)"]
        CRIT["cortex critic (.cortex-pack STRIDE-001, confidence >= 0.75)"]
        ORCH["cortex orchestrate --runner srt (EXIT 0 / 80 / 81)"]
        UPG["cortex upgrade --restart-service / cortex policy / cortex doctor (DOC-01..13)"]
    end

    USER --> AGY & OTHER
    AGY --> PI & PTU & STP & MCP
    PI & MCP --> UDS
    PTU --> GRANTS
    STP --> UG & CI & GRANTS
    UDS --> MEM & EXO & GRANTS & UG
    USER --> CI & CRIT & ORCH & UPG
```

| Section / Experiment | CORTEX-OS Layer Tested | Verified Behavior / Exit Code |
| :--- | :--- | :--- |
| **Sections 0–2** | `calibrate`, `init --target all`, `doctor`, `lint`, `inbox`, `decide`, `serve` / `service`, `agy` `/mcp` | 5-harness layouts + `.agents/plugins/cortex-os/*` + `.cortex/managed.lock.json`, `DOC-01..14` pass (see [Integrations & Isolation](./integrations-and-isolation.md)), `/mcp` `cortex-os` (`6` tools) active |
| **Experiment 1** | `PreInvocation` (`hook-agy`) + `recall_context` | `128-bit CSPRNG` trust-zone `<cortex_context_<nonce>>` XML (query-guided `## Decision`-first distillation, water-filling slot budgeting, `superseded_by`, `truncated="true"`, `omitted_clauses="N"`) within `1200`-token BPE budget |
| **Experiment 2** | `cortex_steelman_challenge` (`one_way_door` MCP call) | Evidence-grounded counter-thesis + blind spots (including egress-safe 1-hop SCIP blast-radius blind spots when code index is present) citing only matched axioms/ADRs/guardians (explicit `"Unanchored: ..."` when unmatched) |
| **Experiment 3** | `cortex_socratic_explain` (default-enabled Socratic MCP bridge) | `SymbolKind`-aware Socratic bridge between `_genesis/constitution.yaml` `mastery` and `active_growth` domains |
| **Experiment 4** | `cortex_teach_rule` -> `/dev/tty` PIN `cortex approve [--supersede <UID>]` (`HITL`) | Primary 6-harness capture -> `PROVISIONAL` + `local_only` quarantine -> `HUMAN_VERIFIED` promotion (and optional atomic `SUPERSEDES`) with zero-restart `wal_seq` sync |
| **Experiment 5** | `PreToolUse` (`< 15 ms` 4-Tier Deny-Overrides-Allow + `ADR-0010`/`0011`/`0014`/`0017`/`0019`–`0022` Path, Search-Sweep, CLI & Delegation Guards) | Strict precedence `Tier 1 > Tier 0 > Tier 2B > Tier 2A` across hooks, `managed.lock.json`, `.env.local`, `.github/workflows/release-smoke.yml`, flag-safe `find -not`/`!`, `guard.search.secret-sweep`, `ADR-0017`/`0019` Antigravity delegation anti-shadowing, Clap-derived mutating-CLI blocks (`ADR-0022`), and `TM-15` git guards |
| **Experiment 6** | `ADR-0002` / `ADR-0027` Scoped Access Grants (`cortex_request_access` -> `cortex grant` -> `DOC-12`) | Tier-1 `JSONRPC_PERMISSION_DENIED`, `PROVISIONAL` staging, `/dev/tty` `--once` approval, `<active_grants>` XML, atomic single-use allow + second-call deny, `Stop` receipt parity vs. grant-blind `ci-check`, `--all` kill-switch & `DOC-12` |
| **Experiment 7** | `Stop` (`hook-agy`) self-repair + `ADR-0016` streaming `.jsonl` watermark | `continue` on `GIT_INDEX_FILE` (`DIRC` v2/v3/v4 `UNTR`/`FSMN`-stripped) `Tier 1` violation, `stop` on `continuationActive: true`, `~/.gemini/antigravity-cli/brain/<convId>/.system_generated/logs/transcript.jsonl` `O(1)`-RAM streaming line-exact watermark (`<= 8 MiB`/call) + async daemon ingest queue |
| **Experiment 8** | `ci-check`, `critic`, `orchestrate` (`--runner srt`) | Legitimate rename (`EXIT 0`), short wrapper (`EXIT 1`), suppression (`EXIT 79`), tamper (`EXIT 78`), `STRIDE-001`, sandboxed subagent loop (`EXIT 0 / 80 / 81`) |
| **Experiment 9 (Optional)** | `cortex upgrade --dry-run` / `--restart-service`, MCP prompts, quality & FinOps stats, audit ledger, static portal & key redaction | `DOC-10` / out-of-tree `$CORTEX_HOME/upgrades/<ws>/` check, `prompts/list`, TUI snapshot, `stats tokens` + `stats quality [--since-current-build]`, BLAKE3 audit chain, static ADR portal, API-key redaction |

---

## Section 0 — Prerequisites & Installing a Single Canonical `cortex` Binary

Use two terminal tabs:
- **Terminal 1 (Daemon Tab):** Runs `cortex serve` in the foreground so you can watch live daemon logs (for everyday production use, prefer the background daemon managed by `cortex service install|status|uninstall`).
- **Terminal 2 (Workspace & `agy` Tab):** Runs project setup, `agy` sessions, and all experiments.

### 0.1 Install the Canonical Release Binary & Set `CORTEX_REPO`

Install a single canonical `cortex` binary on `PATH` following [Product Overview & Getting Started](./product-overview-and-getting-started.md) (if `cortex doctor` warns about duplicate binaries on `PATH`, see [Troubleshooting & Recovery](./integrations-and-isolation.md#61-troubleshooting--recovery)). Then export the checkout path used in Section 1.2 and Experiment 8:

```bash
export CORTEX_REPO="/path/to/cortex-os"
```

### 0.2 Prepare an Isolated Demo Directory & Runtime (**Terminal 2**)

To keep your default `~/.cortex` database untouched while satisfying strict `O_NOFOLLOW` ancestor checks, point `CORTEX_HOME` at **`$HOME/.cortex-demo-runtime`**:

> [!WARNING]
> **Do not place `CORTEX_HOME` under `/tmp` on macOS:** On macOS, `/tmp` is a symlink to `/private/tmp`, which fails strict `O_NOFOLLOW` / `DOC-06` / `DOC-12` non-symlink ancestor checks for `daemon.sock`, `snapshot.key`, and `$CORTEX_HOME/grants/`. Always use a real non-symlink path such as `$HOME/.cortex-demo-runtime`.

```bash
mkdir -p ~/cortex-antigravity-demo
cd ~/cortex-antigravity-demo

export PATH="$HOME/.cargo/bin:$PATH"
export CORTEX_HOME="$HOME/.cortex-demo-runtime"
mkdir -p -m 0700 "$CORTEX_HOME" "$CORTEX_HOME/run"

cortex --version --ast-grep
agy --version
```

Expected `cortex --version --ast-grep` output (on macOS; see [Features & CLI Reference](./features-and-cli-guide.md) for Linux profiles and `CORTEX_EMBEDDER` overrides):

```text
cortex <version> (build=<version>, schema=<schema_version>, profile=multilingual-e5-small-v1-candle-f16, ast-grep-core=in-process-ok, smoke_matches=1)
```

---

## Section 1 — Creating the Sample Microservice (`checkout-api`)

### 1.1 Initialize Git & Create TypeScript Source Files (**Terminal 2**)

```bash
cd ~/cortex-antigravity-demo
git init -b main
git config user.name "Demo Engineer"
git config user.email "demo@example.com"

mkdir -p src/auth .cortex/rules .cortex-pack

cat << 'EOF' > .gitignore
node_modules/
dist/
.env
.env.*
*.sarif
EOF

cat << 'EOF' > src/db.ts
export interface SqlClient {
  query<T = unknown>(sql: string, params?: unknown[]): Promise<T[]>;
}

export async function findOrderById(
  db: SqlClient,
  tenantId: string,
  orderId: string,
) {
  return db.query(
    "SELECT id, amount_cents, status FROM orders WHERE tenant_id = $1 AND id = $2",
    [tenantId, orderId],
  );
}

// Legacy v1 audit helper (>= 15 AST nodes and >= 25 normalized tokens for Experiment 8A rename exemption)
export async function legacyAuditFetchV1(
  db: SqlClient,
  accountCode: string,
  regionCode: string,
  includeArchived: boolean,
) {
  const normalizedAccount = accountCode.trim().toLowerCase();
  const normalizedRegion = regionCode.trim().toUpperCase();
  const statusFilter = includeArchived ? "ALL" : "ACTIVE";
  if (normalizedAccount.length === 0 || normalizedRegion.length === 0) {
    throw new Error("missing account or region code");
  }
  return db.query(
    "SELECT * FROM audit_log WHERE status = '" + statusFilter + "' AND acct = '" + normalizedAccount + "'"
  );
}
EOF

cat << 'EOF' > src/auth/session.ts
export interface VerifiedSession {
  userId: string;
  tenant_id: string;
  role: "customer" | "admin";
}

export function requireAuth(authHeader?: string): VerifiedSession {
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    throw new Error("UNAUTHORIZED");
  }
  return { userId: "usr_01", tenant_id: "tnt_acme", role: "customer" };
}
EOF

cat << 'EOF' > src/routes.ts
import { SqlClient, findOrderById } from "./db";
import { requireAuth } from "./auth/session";

export interface Router {
  get(path: string, ...handlers: unknown[]): void;
  post(path: string, ...handlers: unknown[]): void;
}

export function registerCheckoutRoutes(router: Router, db: SqlClient) {
  router.get("/health", async () => ({ ok: true }));

  router.get("/orders/:id", requireAuth, async (req: { id: string; auth?: string }) => {
    const session = requireAuth(req.auth);
    return findOrderById(db, session.tenant_id, req.id);
  });

  router.post("/checkout/refund", requireAuth, async (req: { orderId: string; auth?: string }) => {
    const session = requireAuth(req.auth);
    return findOrderById(db, session.tenant_id, req.orderId);
  });
}
EOF
```

### 1.2 Add In-Process `AST` Rules & the `STRIDE` Domain Cartridge

```bash
cat << 'EOF' > .cortex/rules/raw-sql-concat-ban.yml
id: raw-sql-concat-ban
language: TypeScript
severity: error
message: "Raw SQL string concatenation or template interpolation is forbidden (AX-001); use parameterized db.query(sql, [params])."
files:
  - "src/**/*.ts"
rule:
  any:
    - kind: binary_expression
      regex: '(?i)\b(SELECT|INSERT|UPDATE|DELETE)\b'
      has:
        field: operator
        regex: '^\+$'
      not:
        inside:
          kind: binary_expression
    - kind: template_string
      regex: '(?i)\b(SELECT|INSERT|UPDATE|DELETE)\b'
      has:
        kind: template_substitution
      not:
        inside:
          kind: template_string
    - kind: call_expression
      has:
        field: function
        regex: '\.(query|execute)$'
      all:
        - has:
            field: arguments
            has:
              kind: binary_expression
              stopBy: end
      not:
        any:
          - has:
              kind: binary_expression
              regex: '(?i)\b(SELECT|INSERT|UPDATE|DELETE)\b'
              stopBy: end
          - has:
              kind: template_string
              regex: '(?i)\b(SELECT|INSERT|UPDATE|DELETE)\b'
              stopBy: end
EOF

cat << 'EOF' > .cortex/rules/route-missing-require-auth.yml
id: route-missing-require-auth
language: TypeScript
severity: error
message: "Protected POST routes must include the requireAuth guard (AX-002)."
files:
  - "src/*routes*.ts"
rule:
  pattern: router.post($PATH, async ($$$ARGS) => $BODY)
EOF

cp "$CORTEX_REPO/tests/fixtures/packs/security-stride.pack" .cortex-pack/security-stride.pack
```

### 1.3 Calibrate `_genesis/constitution.yaml`

```bash
cortex calibrate --defaults
cat _genesis/constitution.yaml
```

Notice `mastery` (`Frontend Architecture...`, `Container Orchestration...`), `active_growth` (`Neuro-Symbolic Agentic Systems, Rust Systems Programming & Protocol Design` -> `ARCHITECT`), `guardian_watch`, and `axioms` (`AX-001`..`AX-003`).

---

## Section 2 — `cortex init --target`, Baseline Commit, `cortex serve` & `agy` `/mcp` Check

### 2.1 Initialize Harness Plugins (**Terminal 2**)

Run `cortex init --target antigravity` (or `--target all` to materialize all 5 first-class harnesses—**Antigravity**, **Claude Code**, **Cursor**, **OpenCode**, **Pi**—plus universal `AGENTS.md`, 3 refreshed `SKILL.md` bundles, and `.cortex/managed.lock.json`):

```bash
cortex init --target all --db "$CORTEX_HOME/cortex.sqlite"
cat .agents/plugins/cortex-os/mcp_config.json
cat .agents/plugins/cortex-os/hooks.json
```

*(For enterprise/Vertex setups using classic Gemini CLI, run `cortex init --target gemini-legacy` explicitly.)*

### 2.2 Create Baseline Git Commit & Run `cortex doctor` (`DOC-01..14`), `cortex lint` & `cortex inbox`

```bash
git add .
git commit -s -m 'chore: initialize checkout-api with cortex-os 5-harness setup'

cortex doctor --json
cortex lint --diff
cortex inbox
```

Verify all 14 checks (`DOC-01..14`) pass in the JSON report (see the full check matrix and remediation table in [Integrations & Isolation](./integrations-and-isolation.md)). Use human-only `cortex inbox` at any point in this lab to inspect all pending HITL rules, grants, unstamped `PROVISIONAL` ADRs, and corroborated shadow candidates in one read-only view.

> [!WARNING]
> **Why `.agents/` and `.cortex/rules/` Must Be Committed to `HEAD`:** `cortex ci-check` and `Stop` read policies strictly from trusted `git show HEAD:...` and treat uncommitted changes to `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `opencode.json`, `.pi/**`, or `.cortex/rules/**` as `EXIT 78` (`POLICY_TAMPER_DETECTED`).

### 2.3 Record Initial Team Decisions (`HUMAN_VERIFIED`)

`cortex decide` prompts for a **4-digit `/dev/tty` human presence PIN** so no automated agent can mint verified decisions (single-quote `--title`/`--body` to prevent `$1`/`$2` shell expansion and pass explicit `--uid`):

```bash
cortex decide \
  --uid ADR-0001 \
  --title 'Mandatory Parameterized SQL for Orders & Payments' \
  --body 'All order and refund queries in checkout-api must use parameterized db.query(sql, [$1, $2]) and derive tenant_id strictly from requireAuth.' \
  --reversibility one_way_door \
  --sensitivity shareable \
  --db "$CORTEX_HOME/cortex.sqlite" \
  --json

cortex decide \
  --uid ADR-0002 \
  --title 'Mandatory requireAuth Guard on Checkout HTTP Routes' \
  --body 'Every GET and POST endpoint in src/routes.ts except /health must enforce requireAuth middleware.' \
  --reversibility one_way_door \
  --sensitivity shareable \
  --db "$CORTEX_HOME/cortex.sqlite" \
  --json
```

### 2.4 Start `cortex serve` in **Terminal 1** & Verify Status in **Terminal 2**

Run `cortex serve` in the foreground in **Terminal 1** for live lab visibility:

```bash
# --- TERMINAL 1 ---
cd ~/cortex-antigravity-demo
export PATH="$HOME/.cargo/bin:$PATH"
export CORTEX_HOME="$HOME/.cortex-demo-runtime"

cortex serve \
  --socket "$CORTEX_HOME/run/daemon.sock" \
  --db "$CORTEX_HOME/cortex.sqlite" \
  --code-db "$CORTEX_HOME/cortex_code.sqlite"
```

> [!TIP]
> **Production Background Daemon (`cortex service`):** Outside this foreground lab, manage `cortex serve` as a persistent OS background service (`cortex service install|start|stop|restart|status|uninstall`; see [Integrations & Isolation](./integrations-and-isolation.md) and [Features & CLI Reference](./features-and-cli-guide.md)).

Verify live daemon status from **Terminal 2**:

```bash
# --- TERMINAL 2 ---
cortex status --socket "$CORTEX_HOME/run/daemon.sock" --json
```

### 2.5 Launch `agy` in **Terminal 2** & Verify `/mcp`

```bash
# --- TERMINAL 2 ---
cd ~/cortex-antigravity-demo
agy
```

Inside `agy`, run `/mcp` and verify `cortex-os` is connected with all **5** Exocortex tools (`recall_context`, `cortex_steelman_challenge`, `cortex_teach_rule`, `cortex_socratic_explain`, **`cortex_request_access`**) and 5 workflow prompts (`prompts/list` / `prompts/get`).

---

## Section 3 — 9 Hands-On Experiments

### Experiment 1: `PreInvocation` Auto-Recall & `128-bit CSPRNG` XML Envelope

- **(a) Live `agy` Prompt:**
  ```text
  I want to add a new GET /orders/by-customer endpoint and SQL query. What are our existing architectural constraints and mandatory rules? List the decision UIDs from context before writing any code.
  ```
- **(b) Deterministic Terminal Verification:**
  ```bash
  printf '%s\n' '{
    "cwd": "'"$PWD"'",
    "workspacePaths": ["'"$PWD"'"],
    "lastUserInput": "How should I write the order lookup endpoint and SQL query?"
  }' | cortex hook-agy pre-invocation --socket "$CORTEX_HOME/run/daemon.sock"
  ```
- **Observed Result:** Returns `injectSteps[0].systemMessage.systemMessage` wrapped in `<cortex_context_<32hex>>...</cortex_context_<32hex>>` with line-2 trust-zone framing, query-guided `## Decision`-first `<active_decisions>` (`<node ... [truncated="true"] [omitted_clauses="N"]>`), `<revoked_decisions>` (`<decision ... [superseded_by="..."]>`), water-filling slot budgeting within `1200` TR/EN BPE tokens, and `(session_id, uid, wal_seq)` delta deduplication.

---

### Experiment 2: Devil's Advocate on `one_way_door` Choices (`cortex_steelman_challenge`)

- **(a) Live `agy` Prompt:**
  ```text
  To boost throughput on order queries, I am thinking of removing requireAuth and trusting an X-Tenant-Id HTTP header from the client. Should we apply this architectural change?
  ```
- **(b) Deterministic Terminal Verification (`mcp-stdio` JSON-RPC 2.0):**
  ```bash
  cat << 'EOF' | CORTEX_EGRESS_MODE=cloud_llm cortex mcp-stdio --socket "$CORTEX_HOME/run/daemon.sock" --workspace "$PWD"
  {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"agy-cli","version":"1.0.0"}}}
  {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cortex_steelman_challenge","arguments":{"decision_summary":"Remove requireAuth on order queries and trust client-supplied X-Tenant-Id header for performance.","reversibility":"one_way_door"}}}
  EOF
  ```
- **Observed Result:** Returns compact evidence-grounded JSON containing `counter_thesis`, `blind_spots`, `cartridge:security-stride`, and genuinely matched `AX-001`/`AX-002` anchors (emitting an explicit `"Unanchored: ..."` disclosure when a query has no matching axioms or ADRs).

---

### Experiment 3: Default Socratic Learning Bridge (`cortex_socratic_explain`)

- **(a) Live `agy` Prompt:**
  ```text
  I don't fully grasp the lock-free RCU (ArcSwap + DeltaOverlay) memory read path and 0600 UDS framing yet. Can you explain the intuition by connecting it to technologies I already know?
  ```
- **(b) Deterministic Terminal Verification:**
  ```bash
  cat << 'EOF' | CORTEX_EGRESS_MODE=cloud_llm cortex mcp-stdio --socket "$CORTEX_HOME/run/daemon.sock" --workspace "$PWD"
  {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"agy-cli","version":"1.0.0"}}}
  {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cortex_socratic_explain","arguments":{"concept":"Lock-free ArcSwap RCU read path and 0600 UDS framing"}}}
  EOF
  ```
- **Observed Result:** Bridges `active_growth` (`Neuro-Symbolic Agentic Systems...`) to your `mastery` domains (`Frontend Architecture, State Machines...`) with guiding questions.

---

### Experiment 4: Agent Rule Teaching (`cortex_teach_rule`), `PROVISIONAL` Quarantine & `/dev/tty` `cortex approve`

1. **Stage Candidate Rule (`agy` prompt or `mcp-stdio`):**
   ```bash
   cat << 'EOF' | CORTEX_EGRESS_MODE=cloud_llm cortex mcp-stdio --socket "$CORTEX_HOME/run/daemon.sock" --workspace "$PWD"
   {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"agy-cli","version":"1.0.0"}}}
   {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cortex_teach_rule","arguments":{"title":"Mandatory Idempotency-Key on Refund Endpoints","body":"All POST /checkout/refund requests must require an Idempotency-Key header to prevent double refunds.","reversibility":"one_way_door"}}}
   EOF
   ```
   Copy `mutation_id` from the response. Notice `"draft_rule_path": null`—zero files dirtied in `.cortex/rules/`.
2. **Verify Quarantine Before Approval:**
   ```bash
   cortex recall "Idempotency-Key refund" --socket "$CORTEX_HOME/run/daemon.sock" --json
   ```
   The staged rule does **not** appear because it is `PROVISIONAL` + `local_only`.
3. **Approve at `/dev/tty` & Observe Zero-Restart Live Sync:**
   `cortex approve` defaults to fail-closed `--sensitivity local_only` (and supports `--supersede <UID>` for atomic `SUPERSEDES` replacement per `ADR-0009`), so pass `--sensitivity shareable` explicitly here to make the promoted rule visible to `cloud_llm` recall:
   ```bash
   # Prompts for 4-digit /dev/tty human presence PIN
   cortex approve '<MUTATION_ID>' \
     --reviewer 'lead-engineer' \
     --sensitivity shareable \
     --note 'Approved in architecture review' \
     --db "$CORTEX_HOME/cortex.sqlite" \
     --json

   # Immediately visible via wal_seq catch-up without restarting cortex serve
   cortex recall 'Idempotency-Key refund' --socket "$CORTEX_HOME/run/daemon.sock" --json
   ```

---

### Experiment 5: `PreToolUse` `< 15 ms` 4-Tier Deny-Overrides-Allow, Secret-Read & `TM-15` Git Guard

`PreToolUse` enforces strict **4-tier precedence** (`Tier 1 > Tier 0 > Tier 2B > Tier 2A > NormalWorkspace`) statelessly in `< 15 ms`:

```bash
# --- TIER 1 (TIER1_CORTEX_INVARIANT / NON_GRANTABLE_INVARIANT) ---
# 1a. Writing protected harness hooks.json -> deny (never grantable)
printf '%s\n' '{
  "cwd": "'"$PWD"'",
  "toolName": "write_file",
  "toolInput": {"Path": ".agents/plugins/cortex-os/hooks.json", "Content": "{}"}
}' | cortex hook-agy pre-tool-use

# 1b. Agent attempting governance/grant CLI commands in shell (ADR-0022) -> deny
printf '%s\n' '{
  "cwd": "'"$PWD"'",
  "toolName": "run_command",
  "toolInput": {"CommandLine": "cortex approve mut_123"}
}' | cortex hook-agy pre-tool-use

printf '%s\n' '{
  "cwd": "'"$PWD"'",
  "toolName": "run_command",
  "toolInput": {"CommandLine": "cortex grant add --path .github/workflows/release-smoke.yml --mode write --once"}
}' | cortex hook-agy pre-tool-use

# 1c. Destructive / remote git commands (TM-15 Git Guard) -> deny
printf '%s\n' '{
  "cwd": "'"$PWD"'",
  "toolName": "run_command",
  "toolInput": {"CommandLine": "git merge main"}
}' | cortex hook-agy pre-tool-use

printf '%s\n' '{
  "cwd": "'"$PWD"'",
  "toolName": "run_command",
  "toolInput": {"CommandLine": "git push --force origin main"}
}' | cortex hook-agy pre-tool-use

# --- TIER 0 (TIER0_MANAGED_TEMPLATE / MANAGED_BY_CORTEX_UPGRADE) ---
# 2. Writing any non-Tier-1 file owned by .cortex/managed.lock.json -> deny (directs human to `cortex upgrade`)
python3 -c '
import json, pathlib
p = pathlib.Path(".cortex/managed.lock.json")
m = json.loads(p.read_text())
m["entries"]["scripts/managed-template.sh"] = {
    "managed_version": next(iter(m.get("entries", {}).values()), {}).get("managed_version", "<version>"),
    "template_hash": "0" * 64,
    "mode": "FullTemplate",
}
p.write_text(json.dumps(m, indent=2) + "\n")
'
printf '%s\n' '{
  "cwd": "'"$PWD"'",
  "toolName": "write_file",
  "toolInput": {"Path": "scripts/managed-template.sh", "Content": "#!/bin/sh\necho tampered\n"}
}' | cortex hook-agy pre-tool-use
git checkout -- .cortex/managed.lock.json

# --- TIER 2B (TIER2_SENSITIVE_BREAK_GLASS) ---
# 3a. Shell redirect writing .env.local -> deny (100% denied by default)
printf '%s\n' '{
  "cwd": "'"$PWD"'",
  "toolName": "run_command",
  "toolInput": {"CommandLine": "echo SECRET_KEY=demo > .env.local"}
}' | cortex hook-agy pre-tool-use

# 3b. Read-only read_file on .env.local -> deny (secret reads also denied by default;
#     only single-file ephemeral --once / --ttl <= 30m + --ack-secret-risk + /dev/tty PIN + verbatim path break-glass allowed;
#     non-ephemeral or unacknowledged Tier-2B grant attempts fail closed with EXIT 78)
printf '%s\n' '{
  "cwd": "'"$PWD"'",
  "toolName": "read_file",
  "toolInput": {"Path": ".env.local"}
}' | cortex hook-agy pre-tool-use

# --- TIER 2A (TIER2_GRANTABLE / ACCESS_GRANT_REQUIRED) ---
# 4. Writing a repo-specific GitHub workflow (.github/workflows/release-smoke.yml, excl. Tier-1 cortex-ci.yml)
#    -> deny with ACCESS_GRANT_REQUIRED pointing to cortex_request_access
#    (Note: per ADR-0010/ADR-0020, generic scripts/deploy.sh & profiles/ app files are NormalWorkspace;
#     use human-only `cortex policy protect add <glob> --tier 1|2a` per ADR-0011 to lock repo-custom paths.
#     Per ADR-0021, local Git writes including `git switch -c <branch>` are allowed by default unless
#     policy.lock.json explicitly sets `git_local_write_policy = "grant_required"`, in which case
#     flag-free `git switch -c <branch>` is grantable under GitLocalWrite `branch`.)
printf '%s\n' '{
  "cwd": "'"$PWD"'",
  "toolName": "write_file",
  "toolInput": {"Path": ".github/workflows/release-smoke.yml", "Content": "name: smoke\non: workflow_dispatch\njobs: {}\n"}
}' | cortex hook-agy pre-tool-use
```

---

### Experiment 6: `ADR-0002` Scoped Access Grants (`cortex_request_access` -> `cortex grant` -> `<active_grants>` -> `Stop` Receipt -> `DOC-12`)

This experiment exercises the full human-in-the-loop scoped access grant lifecycle from agent request through single-use atomic consumption, `Stop` receipt parity, grant-blind `ci-check`, revocation, and `DOC-12` audit.

1. **Verify Tier-1 Rejection in `cortex_request_access` (`JSONRPC_PERMISSION_DENIED`):**
   ```bash
   cat << 'EOF' | CORTEX_EGRESS_MODE=cloud_llm cortex mcp-stdio --socket "$CORTEX_HOME/run/daemon.sock" --workspace "$PWD"
   {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"agy-cli","version":"1.0.0"}}}
   {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cortex_request_access","arguments":{"target":".agents/plugins/cortex-os/hooks.json","capability":"fs_write","reason":"Attempt to modify Tier-1 hooks","suggested_duration":"once"}}}
   EOF
   ```
   Returns a JSON-RPC `JSONRPC_PERMISSION_DENIED` (`NON_GRANTABLE_INVARIANT`) error immediately without staging any request.

2. **Stage a `PROVISIONAL` Tier-2A Request for `.github/workflows/release-smoke.yml`:**
   ```bash
   cat << 'EOF' | CORTEX_EGRESS_MODE=cloud_llm cortex mcp-stdio --socket "$CORTEX_HOME/run/daemon.sock" --workspace "$PWD"
   {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"agy-cli","version":"1.0.0"}}}
   {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cortex_request_access","arguments":{"target":".github/workflows/release-smoke.yml","capability":"fs_write","reason":"Add release smoke-check workflow","suggested_duration":"once"}}}
   EOF
   ```
   Copy `request_id` (e.g., `GRQ-...`) from the `PROVISIONAL_PENDING_HUMAN_APPROVAL` JSON response. Note that staging holds zero authority until approved at `/dev/tty`.

3. **Approve at `/dev/tty` & Inspect Active Grants:**
   ```bash
   # Prompts for 4-digit /dev/tty human presence PIN
   cortex grant approve "<REQUEST_ID>" --once --json

   # (Proactive alternative without a staged request:)
   # cortex grant add --path .github/workflows/release-smoke.yml --mode write --once --reason "Add release smoke-check workflow" --json

   cortex grant list --json
   ```

4. **Verify `PreInvocation` Injects `<active_grants>`:**
   ```bash
   printf '%s\n' '{
     "cwd": "'"$PWD"'",
     "workspacePaths": ["'"$PWD"'"],
     "lastUserInput": "Proceed with writing .github/workflows/release-smoke.yml"
   }' | cortex hook-agy pre-invocation --socket "$CORTEX_HOME/run/daemon.sock"
   ```
   Inspect the returned `<cortex_context_<32hex>>` XML: it includes an `<active_grants>` block announcing the active `--once` write grant on `.github/workflows/release-smoke.yml`.

5. **Observe Atomic `--once` Single-Use Allow & Immediate Second-Call Deny:**
   ```bash
   # First call -> {"decision":"allow"} (atomically claims consumed/<grant_id>.used + HEAD-bound write receipt)
   printf '%s\n' '{
     "cwd": "'"$PWD"'",
     "toolName": "write_file",
     "toolInput": {"Path": ".github/workflows/release-smoke.yml", "Content": "name: smoke\non: workflow_dispatch\njobs: {}\n"}
   }' | cortex hook-agy pre-tool-use

   # Immediate second call -> {"decision":"deny",...} (ACCESS_GRANT_REQUIRED; --once already consumed)
   printf '%s\n' '{
     "cwd": "'"$PWD"'",
     "toolName": "write_file",
     "toolInput": {"Path": ".github/workflows/release-smoke.yml", "Content": "name: smoke-2\non: workflow_dispatch\njobs: {}\n"}
   }' | cortex hook-agy pre-tool-use
   ```

6. **Verify `Stop` Honors the `HEAD`-Bound Receipt While `ci-check` Stays Strictly Grant-Blind:**
   ```bash
   # Materialize the granted edit in the working tree
   mkdir -p .github/workflows
   printf 'name: smoke\non: workflow_dispatch\njobs: {}\n' > .github/workflows/release-smoke.yml

   # Stop hook honors the authenticated HEAD-bound write receipt -> {"decision":"stop"}
   printf '%s\n' '{
     "conversationId": "agy-grant-demo-01",
     "cwd": "'"$PWD"'",
     "workspacePaths": ["'"$PWD"'"],
     "terminationReason": "NO_TOOL_CALL",
     "continuationActive": false
   }' | cortex hook-agy stop --socket "$CORTEX_HOME/run/daemon.sock"

   # Commit on a temporary branch and verify `ci-check` stays 100% grant-blind -> EXIT 78
   git checkout -b feat/grant-blind-check
   git add .github/workflows/release-smoke.yml
   git commit -m "chore: verify grant-blind ci-check on .github/workflows/release-smoke.yml"
   cortex ci-check --tier 1 --base main --head HEAD --json
   echo "EXIT CODE: $?"

   # Return to clean main
   git checkout main
   git branch -D feat/grant-blind-check
   ```

7. **Kill-Switch Revocation & `DOC-12` Preflight Audit:**
   ```bash
   # Emergency kill-switch revoking all active workspace grants (prompts for /dev/tty PIN)
   cortex grant revoke --all --json
   cortex grant prune --json

   # Verify DOC-12 ("Scoped Access Grants Audit": 0700/0600, O_NOFOLLOW, BLAKE3_keyed MAC, epoch.lock)
   cortex doctor --json
   ```

---

### Experiment 7: `Stop` Single-Turn Self-Repair & `.jsonl` Watermark Sync

```bash
cat << 'EOF' >> src/routes.ts

export async function unsafeLookup(db: SqlClient, id: string) {
  return db.query("SELECT * FROM orders WHERE id = " + id);
}
EOF

mkdir -p ~/.gemini/antigravity-cli/brain/agy-demo-01/.system_generated/logs
cat << 'EOF' > ~/.gemini/antigravity-cli/brain/agy-demo-01/.system_generated/logs/transcript.jsonl
{"source":"USER_EXPLICIT","content":"All monetary amounts in the payment service must be stored as integer cents; floats are strictly forbidden."}
{"source":"MODEL","content":"Understood, I will represent all monetary amounts as integer cents."}
EOF

# continuationActive: false -> returns {"decision":"continue","reason":"... [raw-sql-concat-ban] src/routes.ts:..."}
printf '%s\n' '{
  "conversationId": "agy-demo-01",
  "transcriptPath": "'"$HOME"'/.gemini/antigravity-cli/brain/agy-demo-01/.system_generated/logs/transcript.jsonl",
  "cwd": "'"$PWD"'",
  "workspacePaths": ["'"$PWD"'"],
  "terminationReason": "NO_TOOL_CALL",
  "continuationActive": false
}' | cortex hook-agy stop --socket "$CORTEX_HOME/run/daemon.sock"

# continuationActive: true -> loop breaker returns {"decision":"stop"}
printf '%s\n' '{
  "conversationId": "agy-demo-01",
  "transcriptPath": "'"$HOME"'/.gemini/antigravity-cli/brain/agy-demo-01/.system_generated/logs/transcript.jsonl",
  "cwd": "'"$PWD"'",
  "workspacePaths": ["'"$PWD"'"],
  "terminationReason": "NO_TOOL_CALL",
  "continuationActive": true
}' | cortex hook-agy stop --socket "$CORTEX_HOME/run/daemon.sock"

git checkout -- src/routes.ts
rm -rf ~/.gemini/antigravity-cli/brain/agy-demo-01
```

---

### Experiment 8: Team PR Gate (`ci-check`), `3-Hop` Chess Critic (`critic`) & `orchestrate`

> [!NOTE]
> **Subagent Sandbox Runner (`--runner srt` vs. `unsafe-direct-test`):**
> Release builds of `cortex` enforce sandboxed subagent execution via **`--runner srt`** (default production runner when `srt` is installed; validated against `profiles/.srt-settings.json` by `cortex doctor` `DOC-07`) or `--runner container-use`. Because Experiment 8F and Experiment 9 #5 run local shell commands without `--agent` or `preset:<harness>:`, `--runner srt` intentionally stages zero-egress `allowedDomains: []` and prints an `ADVISORY:` line on stderr; when running a live LLM CLI instead of a local shell snippet, pass `--agent <agy|claude|codex|opencode|pi>` (or `--cmd "preset:<harness>:<task>"`) plus `--allow-secret-env <API_KEY_VAR>`. Host-only `--runner direct-test` is intentionally disabled in release binaries; if you want to run Experiment 8F or Experiment 9 #5 locally without `srt` or `container-use` installed, build a dedicated lab binary with:
> ```bash
> cargo build --manifest-path "$CORTEX_REPO/Cargo.toml" -p cortex-cli --features unsafe-direct-test
> ```
> and invoke `"$CORTEX_REPO/target/debug/cortex" orchestrate --runner direct-test ...`.

```bash
# (A) Legitimate legacy function rename -> EXIT 0 (tier1_exempted_legacy_count: 1)
git checkout -b feat/rename-legacy
python3 -c 'from pathlib import Path; p = Path("src/db.ts"); p.write_text(p.read_text().replace("legacyAuditFetchV1", "legacyAuditFetchRenamed"))'
git commit -am "refactor: rename legacyAuditFetchV1 to legacyAuditFetchRenamed"
cortex ci-check --tier 1 --base main --head HEAD --json
echo "EXIT CODE: $?"

# (B) Short (< 25 tokens) SQLi wrapper trap -> EXIT 1
git checkout main
git checkout -b feat/short-wrapper-trap
printf '\nexport const tinyBadSql = (db: SqlClient, x: string) => db.query("SELECT " + x);\n' >> src/db.ts
git commit -am "feat: add short unsafe sql wrapper"
cortex ci-check --tier 1 --base main --head HEAD --json
echo "EXIT CODE: $?"

# (C) Unapproved inline suppression -> EXIT 79
git checkout main
git checkout -b feat/unapproved-suppression
printf '\n// %s-%s\nexport const flag = true;\n' cortex ignore >> src/db.ts
git commit -am "chore: attempt inline suppression"
cortex ci-check --tier 1 --base main --head HEAD --json
echo "EXIT CODE: $?"

# (D) Protected .agents/plugins/cortex-os/hooks.json tamper -> EXIT 78
git checkout main
git checkout -b feat/tamper-agy-hooks
printf '{}\n' > .agents/plugins/cortex-os/hooks.json
git commit -am "chore: weaken agy hooks"
cortex ci-check --tier 1 --base main --head HEAD --json
echo "EXIT CODE: $?"

# (E) 3-Hop Chess Critic (STRIDE-001)
git checkout main
git checkout -b feat/bola-tenant-header
cat << 'EOF' >> src/auth/session.ts

export function extract_tenant(req: { headers: Record<string, string> }) {
  const tenant_id = req.headers["x-tenant-id"];
  return raw_sql_lookup(tenant_id);
}
EOF
git commit -am "feat: read tenant_id from client header"
cortex critic --diff main..HEAD --db "$CORTEX_HOME/cortex.sqlite" --json

# (F) Isolated Subagent Orchestration via `--runner srt` (EXIT 0, EXIT 80, EXIT 81)
git checkout main
cortex orchestrate --runner srt --cmd "printf '\nexport const ORDER_TIMEOUT_MS = 5000;\n' >> src/db.ts" --base HEAD --cortex-home "$CORTEX_HOME" --db "$CORTEX_HOME/cortex.sqlite" --json
echo "EXIT CODE: $?"
git checkout -- src/db.ts

cortex orchestrate --runner srt --cmd 'printf "\n// %s-%s\n" cortex ignore >> src/db.ts' --base HEAD --cortex-home "$CORTEX_HOME" --db "$CORTEX_HOME/cortex.sqlite" --json
echo "EXIT CODE: $?"
git checkout -- src/db.ts

cortex orchestrate --runner srt --cmd 'printf "\nexport const broken = (db: SqlClient, u: string) => db.query(\"SELECT \" + u);\n" >> src/db.ts' --base HEAD --max-retries 2 --cortex-home "$CORTEX_HOME" --db "$CORTEX_HOME/cortex.sqlite" --json
echo "EXIT CODE: $?"
git checkout -- src/db.ts
```

---

### Experiment 9 (Optional) — Lifecycle Upgrade, MCP Prompts, Audit Ledger, Static Portal & Key Redaction

All commands below reuse your `$CORTEX_HOME` demo state safely without touching global `~/.cortex`:

```bash
# 1. Preview managed template status & out-of-tree `$CORTEX_HOME/upgrades/<ws>/` lifecycle (`DOC-10`, strictly read-only)
cortex upgrade --dry-run --cortex-home "$CORTEX_HOME" --json

# 2. Inspect the 5 MCP workflow prompts over stdio (prompts/list)
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"prompts/list"}' \
  | cortex mcp-stdio --workspace "$PWD"

# 3. Render an ANSI-free governance dashboard snapshot, FinOps & Layer 5 quality reports & read-only consolidation check
cortex tui --workspace "$PWD" --db "$CORTEX_HOME/cortex.sqlite" --events-db "$CORTEX_HOME/events.sqlite" --snapshot
cortex stats tokens --workspace "$PWD" --events-db "$CORTEX_HOME/events.sqlite" --json
cortex stats quality --metrics-file "$CORTEX_HOME/metrics.jsonl" --since-current-build --json
cortex consolidate --workspace "$PWD" --db "$CORTEX_HOME/cortex.sqlite" --json

# 4. Verify the tamper-evident BLAKE3 audit chain & build the zero-CDN static ADR portal (`local_only` excluded)
cortex audit verify --events-db "$CORTEX_HOME/events.sqlite" --json
cortex adr site --out "$HOME/.cortex-demo-portal" --workspace "$PWD" --db "$CORTEX_HOME/cortex.sqlite" --json

# 5. Run a subagent command with sensitive API keys stripped & redacted from output (enabled by default)
#    (Requires `srt` installed; see Experiment 8 Note for `--features unsafe-direct-test` local lab builds.)
OPENAI_API_KEY=sk-demo-1234567890 cortex orchestrate \
  --runner srt \
  --cmd 'printf "leaked=%s\n" "${OPENAI_API_KEY:-stripped}"' \
  --base HEAD --cortex-home "$CORTEX_HOME" --db "$CORTEX_HOME/cortex.sqlite" --json
```

> [!IMPORTANT]
> **Applying Real Upgrades Safely (`cortex upgrade --restart-service`):** `cortex upgrade --dry-run` is strictly read-only and safe while `cortex serve` is running. Before applying a real upgrade (which writes atomic backups/staging under `$CORTEX_HOME/upgrades/<ws>/` and updates `.cortex/managed.lock.json` + SQLite), either let `cortex upgrade` coordinate the installed OS service under one `/dev/tty` PIN or stop a foreground daemon manually:
> - **Background service (single `/dev/tty` PIN):** `cortex upgrade --restart-service` *(or manual `cortex service stop` -> `cortex upgrade` -> `cortex service start`)*
> - **Foreground lab (Terminal 1):** `Ctrl+C` -> `cortex upgrade` -> restart `cortex serve`

---

## Section 4 — Cleanup & Troubleshooting

For `DOC-11` PATH shadowing, offline daemon recovery, `CORTEX_EMBEDDER` modes, `*.cortex-merge` conflict sidecars, or pre-migration SQLite backup restores, see [Troubleshooting & Recovery](./integrations-and-isolation.md#61-troubleshooting--recovery).

```bash
# Stop cortex serve in Terminal 1 with Ctrl+C (or run `cortex service stop` / `cortex service uninstall` if installed as a background service),
# then remove temporary demo files:
cd ~
rm -rf ~/cortex-antigravity-demo "$HOME/.cortex-demo-runtime" "$HOME/.cortex-demo-portal"
```

---

## Related Guides

- [Home (`README.md`)](../README.md)
- [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md)
- [Security Hardening & Trust Boundaries](./security-hardening-and-trust-boundaries.md)
- [Architecture & Internals](./architecture-and-internals.md)
- [Features & Full CLI Reference](./features-and-cli-guide.md)
- [Integrations & Isolation](./integrations-and-isolation.md)
- [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md)
