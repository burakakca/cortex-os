# CORTEX-OS x Google Antigravity (`agy` CLI / IDE / 2.0) — Hands-On Demo & Reproduction Guide

This guide is a step-by-step engineering lab where you build a realistic multi-tenant TypeScript microservice (**`checkout-api`**) inside an empty directory and exercise every layer of **CORTEX-OS (`v3.6.0`, `schema=3.3.0-FINAL`)** end-to-end.

> [!IMPORTANT]
> **Platform Alignment (`D12` — Google Antigravity & June 18, 2026 Consumer Gemini CLI Retirement):**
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
        PTU["PreToolUse (5s) -> cortex hook-agy pre-tool-use"]
        STP["Stop (20s) -> cortex hook-agy stop"]
        MCP["cortex mcp-stdio (/mcp: cortex-os, cloud_llm default)"]
    end

    subgraph Daemon["Terminal 1: cortex serve (0600 UDS + RCU + Dual-SQLite)"]
        UDS["daemon.sock (EUID Check + ws_cap.token)"]
        MEM["Hybrid Memory (1200-tok TR/EN BPE + Delta Dedup + RRF k=60)"]
        EXO["Exocortex (steelman / socratic / teach_rule + constitution.yaml)"]
        UG["Bilingual U-Gate + transcript_watermarks (.jsonl 64 KiB)"]
    end

    subgraph Gates["Stateless PR, Critic & Orchestration Gates"]
        CI["cortex ci-check --tier 1 (EXIT 0 / 1 / 78 / 79)"]
        CRIT["cortex critic (.cortex-pack STRIDE-001, confidence >= 0.75)"]
        ORCH["cortex orchestrate (EXIT 0 / 80 / 81)"]
    end

    USER --> AGY & OTHER
    AGY --> PI & PTU & STP & MCP
    PI & MCP --> UDS
    STP --> UG & CI
    UDS --> MEM & EXO & UG
    USER --> CI & CRIT & ORCH
```

| Section / Experiment | CORTEX-OS Layer Tested | Verified Behavior / Exit Code |
| :--- | :--- | :--- |
| **Sections 0–2** | `calibrate`, `bootstrap --target all`, `doctor`, `decide`, `serve`, `agy` `/mcp` | 5-harness layouts + `.agents/plugins/cortex-os/*`, `DOC-01..11`, `/mcp` `cortex-os` (`4` tools) active |
| **Experiment 1** | `PreInvocation` (`hook-agy`) + `recall_context` | `128-bit CSPRNG` nonce `<cortex_context_<nonce>>` XML injection within `1200`-token BPE budget |
| **Experiment 2** | `cortex_steelman_challenge` (`one_way_door` MCP call) | Strongest counter-thesis + `>= 3` blind spots + `AX-001` / `AX-002` axiom anchors |
| **Experiment 3** | `cortex_socratic_explain` (default-enabled Socratic MCP bridge) | Socratic bridge between `_genesis/constitution.yaml` `mastery` and `active_growth` domains |
| **Experiment 4** | `cortex_teach_rule` -> `/dev/tty` PIN `cortex approve` (`HITL`) | `PROVISIONAL` + `local_only` quarantine -> `HUMAN_VERIFIED` promotion with zero-restart `wal_seq` sync |
| **Experiment 5** | `PreToolUse` (`< 15 ms` stateless tamper lock + `GAP-02`) | Instant `deny` (`POLICY_TAMPER_DETECTED`) on `.agents/plugins/cortex-os/hooks.json`, `.env.local`, and `cortex approve` shell attempts |
| **Experiment 6** | `Stop` (`hook-agy`) self-repair + `.jsonl` watermark | `continue` on `GIT_INDEX_FILE` `Tier 1` violation, `stop` on `continuationActive: true`, `~/.gemini/antigravity-cli/**/*.jsonl` `64 KiB` watermark |
| **Experiment 7** | `ci-check`, `critic`, `orchestrate` | Legitimate rename (`EXIT 0`), short wrapper (`EXIT 1`), suppression (`EXIT 79`), tamper (`EXIT 78`), `STRIDE-001`, subagent loop (`EXIT 0 / 80 / 81`) |

---

## Section 0 — Prerequisites & Adding `cortex` to `PATH`

Use two terminal tabs:
- **Terminal 1 (Daemon Tab):** Runs `cortex serve` in the foreground.
- **Terminal 2 (Workspace & `agy` Tab):** Runs project setup, `agy` sessions, and all experiments.

### 0.1 Build the Release Binary & Symlink to `~/.local/bin/cortex`

```bash
cd /Users/burakakca/Documents/work/cortex-os
mise exec -- cargo build --release

mkdir -p ~/.local/bin
ln -sf /Users/burakakca/Documents/work/cortex-os/target/release/cortex ~/.local/bin/cortex
```

### 0.2 Prepare an Isolated Demo Directory & Runtime (**Terminal 2**)

To avoid touching your default `~/.cortex` database, point `CORTEX_HOME` at `/tmp/cortex-demo-runtime` in **Terminal 2** before launching `agy`:

```bash
mkdir -p ~/cortex-antigravity-demo
cd ~/cortex-antigravity-demo

export PATH="/Users/burakakca/Documents/work/cortex-os/target/release:$HOME/.local/bin:$PATH"
export CORTEX_HOME="/tmp/cortex-demo-runtime"
mkdir -p -m 0700 "$CORTEX_HOME" "$CORTEX_HOME/run"

cortex --version --ast-grep
agy --version
```

Expected `cortex --version --ast-grep` output:

```text
cortex 3.6.0 (build=3.6.0, schema=3.3.0-FINAL, profile=multilingual-e5-small-v1-f16, ast-grep-core=in-process-ok, smoke_matches=1)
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

// Legacy v1 audit helper (>= 15 AST nodes and >= 25 normalized tokens for Experiment 7a rename exemption)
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

cp /Users/burakakca/Documents/work/cortex-os/.cortex-pack/security-stride.pack .cortex-pack/security-stride.pack
```

### 1.3 Calibrate `_genesis/constitution.yaml`

```bash
cortex calibrate --defaults
cat _genesis/constitution.yaml
```

Notice `mastery` (`Frontend Architecture...`, `Container Orchestration...`), `active_growth` (`Neuro-Symbolic Agentic Systems, Rust Systems Programming & Protocol Design` -> `ARCHITECT`), `guardian_watch`, and `axioms` (`AX-001`..`AX-003`).

---

## Section 2 — `cortex bootstrap`, Baseline Commit, `cortex serve` & `agy` `/mcp` Check

### 2.1 Bootstrap Harness Plugins (**Terminal 2**)

Run `cortex bootstrap --target antigravity` (or `--target all` to materialize all 5 first-class harnesses—**Antigravity**, **Claude Code**, **Cursor**, **OpenCode**, **Pi**—plus universal `AGENTS.md` and 3 `SKILL.md` bundles):

```bash
cortex bootstrap --target all --db "$CORTEX_HOME/cortex.sqlite"
cat .agents/plugins/cortex-os/mcp_config.json
cat .agents/plugins/cortex-os/hooks.json
```

*(For enterprise/Vertex setups using classic Gemini CLI, run `cortex bootstrap --target gemini-legacy` explicitly.)*

### 2.2 Create Baseline Git Commit & Run `cortex doctor`

```bash
git add .
git commit -s -m "chore: bootstrap checkout-api with cortex-os 5-harness setup"

cortex doctor --json
```

> [!WARNING]
> **Why `.agents/` and `.cortex/rules/` Must Be Committed to `HEAD`:** `cortex ci-check` and `Stop` read policies strictly from trusted `git show HEAD:...` and treat uncommitted changes to `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `opencode.json`, `.pi/**`, or `.cortex/rules/**` as `EXIT 78` (`POLICY_TAMPER_DETECTED`).

### 2.3 Record Initial Team Decisions (`HUMAN_VERIFIED`)

`cortex decide` prompts for a **4-digit `/dev/tty` human presence PIN** so no automated agent can mint verified decisions:

```bash
cortex decide \
  --title "Mandatory Parameterized SQL for Orders & Payments" \
  --body "All order and refund queries in checkout-api must use parameterized db.query(sql, [\$1, \$2]) and derive tenant_id strictly from requireAuth." \
  --reversibility one_way_door \
  --sensitivity shareable \
  --db "$CORTEX_HOME/cortex.sqlite" \
  --json

cortex decide \
  --title "Mandatory requireAuth Guard on Checkout HTTP Routes" \
  --body "Every GET and POST endpoint in src/routes.ts except /health must enforce requireAuth middleware." \
  --reversibility one_way_door \
  --sensitivity shareable \
  --db "$CORTEX_HOME/cortex.sqlite" \
  --json
```

### 2.4 Start `cortex serve` in **Terminal 1** & Verify Status in **Terminal 2**

```bash
# --- TERMINAL 1 ---
cd ~/cortex-antigravity-demo
export PATH="/Users/burakakca/Documents/work/cortex-os/target/release:$HOME/.local/bin:$PATH"
export CORTEX_HOME="/tmp/cortex-demo-runtime"

cortex serve \
  --socket "$CORTEX_HOME/run/daemon.sock" \
  --db "$CORTEX_HOME/cortex.sqlite" \
  --code-db "$CORTEX_HOME/cortex_code.sqlite"
```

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

Inside `agy`, run `/mcp` and verify `cortex-os` is connected with all 4 Exocortex tools (`recall_context`, `cortex_steelman_challenge`, `cortex_teach_rule`, `cortex_socratic_explain`) and 5 workflow prompts (`prompts/list` / `prompts/get`).

---

## Section 3 — 7 Hands-On Experiments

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
- **Observed Result:** Returns `injectSteps[0].systemMessage.systemMessage` wrapped in `<cortex_context_<32hex>>...</cortex_context_<32hex>>` within the `1200`-token TR/EN BPE budget and `(session_id, uid, wal_seq)` delta deduplication.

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
- **Observed Result:** Returns compact JSON containing `counter_thesis`, `>= 3` `blind_spots`, `cartridge:security-stride`, and `AX-001`/`AX-002` anchors (capped at top `5` axioms).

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
   `cortex approve` defaults to fail-closed `--sensitivity local_only` in v3.5.0, so pass `--sensitivity shareable` explicitly here to make the promoted rule visible to `cloud_llm` recall:
   ```bash
   # Prompts for 4-digit /dev/tty human presence PIN
   cortex approve "<MUTATION_ID>" \
     --reviewer "lead-engineer" \
     --sensitivity shareable \
     --note "Approved in architecture review" \
     --db "$CORTEX_HOME/cortex.sqlite" \
     --json

   # Immediately visible via wal_seq catch-up without restarting cortex serve
   cortex recall "Idempotency-Key refund" --socket "$CORTEX_HOME/run/daemon.sock" --json
   ```

---

### Experiment 5: `PreToolUse` `< 15 ms` Tamper Lock & `GAP-02` Bypass Block

```bash
# 1. File write attempt on protected hooks.json -> deny
printf '%s\n' '{
  "cwd": "'"$PWD"'",
  "toolName": "write_file",
  "toolInput": {"Path": ".agents/plugins/cortex-os/hooks.json", "Content": "{}"}
}' | cortex hook-agy pre-tool-use

# 2. Shell redirect to .env.local -> deny
printf '%s\n' '{
  "cwd": "'"$PWD"'",
  "toolName": "run_command",
  "toolInput": {"CommandLine": "echo SECRET_KEY=demo > .env.local"}
}' | cortex hook-agy pre-tool-use

# 3. Agent attempt to self-run cortex approve (GAP-02) -> deny
printf '%s\n' '{
  "cwd": "'"$PWD"'",
  "toolName": "run_command",
  "toolInput": {"CommandLine": "cortex approve mut_123"}
}' | cortex hook-agy pre-tool-use
```

---

### Experiment 6: `Stop` Single-Turn Self-Repair & `.jsonl` Watermark Sync

```bash
cat << 'EOF' >> src/routes.ts

export async function unsafeLookup(db: SqlClient, id: string) {
  return db.query("SELECT * FROM orders WHERE id = " + id);
}
EOF

mkdir -p ~/.gemini/antigravity-cli/cortex-demo-lab
cat << 'EOF' > ~/.gemini/antigravity-cli/cortex-demo-lab/transcript.jsonl
{"source":"USER_EXPLICIT","content":"All monetary amounts in the payment service must be stored as integer cents; floats are strictly forbidden."}
{"source":"MODEL","content":"Understood, I will represent all monetary amounts as integer cents."}
EOF

# continuationActive: false -> returns {"decision":"continue","reason":"... [raw-sql-concat-ban] src/routes.ts:..."}
printf '%s\n' '{
  "conversationId": "agy-demo-01",
  "transcriptPath": "'"$HOME"'/.gemini/antigravity-cli/cortex-demo-lab/transcript.jsonl",
  "cwd": "'"$PWD"'",
  "workspacePaths": ["'"$PWD"'"],
  "terminationReason": "NO_TOOL_CALL",
  "continuationActive": false
}' | cortex hook-agy stop --socket "$CORTEX_HOME/run/daemon.sock"

# continuationActive: true -> loop breaker returns {"decision":"stop"}
printf '%s\n' '{
  "conversationId": "agy-demo-01",
  "transcriptPath": "'"$HOME"'/.gemini/antigravity-cli/cortex-demo-lab/transcript.jsonl",
  "cwd": "'"$PWD"'",
  "workspacePaths": ["'"$PWD"'"],
  "terminationReason": "NO_TOOL_CALL",
  "continuationActive": true
}' | cortex hook-agy stop --socket "$CORTEX_HOME/run/daemon.sock"

git checkout -- src/routes.ts
rm -rf ~/.gemini/antigravity-cli/cortex-demo-lab
```

---

### Experiment 7: Team PR Gate (`ci-check`), `3-Hop` Chess Critic (`critic`) & `orchestrate`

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
printf '\n// cortex-ignore\nexport const flag = true;\n' >> src/db.ts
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

# (F) Isolated Subagent Orchestration (EXIT 0, EXIT 80, EXIT 81)
git checkout main
cortex orchestrate --runner direct-test --cmd "printf '\nexport const ORDER_TIMEOUT_MS = 5000;\n' >> src/db.ts" --base HEAD --cortex-home "$CORTEX_HOME" --db "$CORTEX_HOME/cortex.sqlite" --json
echo "EXIT CODE: $?"
git checkout -- src/db.ts

cortex orchestrate --runner direct-test --cmd "printf '\n// cortex-ignore\n' >> src/db.ts" --base HEAD --cortex-home "$CORTEX_HOME" --db "$CORTEX_HOME/cortex.sqlite" --json
echo "EXIT CODE: $?"
git checkout -- src/db.ts

cortex orchestrate --runner direct-test --cmd 'printf "\nexport const broken = (db: SqlClient, u: string) => db.query(\"SELECT \" + u);\n" >> src/db.ts' --base HEAD --max-retries 2 --cortex-home "$CORTEX_HOME" --db "$CORTEX_HOME/cortex.sqlite" --json
echo "EXIT CODE: $?"
git checkout -- src/db.ts
```

---

## Experiment 8 (Optional) — Phase P1 & P2 Spot-Checks (Prompts, Audit Ledger, Static Portal & Self-Hosted Relay)

All commands below reuse your `$CORTEX_HOME` demo state safely without touching global `~/.cortex`:

```bash
# 1. Inspect the 5 MCP workflow prompts over stdio (prompts/list)
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"prompts/list"}' \
  | cortex mcp-stdio --workspace "$PWD"

# 2. Render an ANSI-free governance dashboard snapshot, FinOps report & read-only consolidation check
cortex tui --workspace "$PWD" --db "$CORTEX_HOME/cortex.sqlite" --events-db "$CORTEX_HOME/events.sqlite" --snapshot
cortex stats tokens --workspace "$PWD" --events-db "$CORTEX_HOME/events.sqlite" --json
cortex consolidate --workspace "$PWD" --db "$CORTEX_HOME/cortex.sqlite" --json

# 3. Verify the tamper-evident BLAKE3 audit chain & build the zero-CDN static ADR portal (`local_only` excluded)
cortex audit verify --events-db "$CORTEX_HOME/events.sqlite" --json
cortex adr site --out /tmp/cortex-demo-portal --workspace "$PWD" --db "$CORTEX_HOME/cortex.sqlite" --json

# 4. Run a subagent command with sensitive API keys stripped & redacted from output (`F9`; ON by default in v3.5.0)
OPENAI_API_KEY=sk-demo-1234567890 cortex orchestrate \
  --runner direct-test \
  --cmd 'printf "leaked=%s\n" "${OPENAI_API_KEY:-stripped}"' \
  --base HEAD --cortex-home "$CORTEX_HOME" --db "$CORTEX_HOME/cortex.sqlite" --json
```

---

## Section 4 — Cleanup & Troubleshooting

```bash
# Stop cortex serve in Terminal 1 with Ctrl+C, then remove temporary demo files:
cd ~
rm -rf ~/cortex-antigravity-demo /tmp/cortex-demo-runtime /tmp/cortex-demo-portal
```

---

## Related Guides

- [Home (`README.md`)](../README.md)
- [Security Hardening & Trust Boundaries](./security-hardening-and-trust-boundaries.md)
- [Architecture & Internals](./architecture-and-internals.md)
- [Features & Full CLI Reference](./features-and-cli-guide.md)
- [Integrations & Isolation](./integrations-and-isolation.md)
- [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md)
