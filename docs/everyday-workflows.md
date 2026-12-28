# Everyday Workflows

**Short, copy-paste recipes for the six tasks you will actually do day-to-day with CORTEX-OS.**

- **Version & Schema SSOT:** See [Versioning & Release Architecture](./internals/versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).
- **Navigation:** [Home (`README.md`)](../README.md) · [How It Works](./how-it-works.md) · [Getting Started](./getting-started.md) · [CI & Teams](./ci-and-teams.md) · [Docs Index](./README.md)

> [!TIP]
> Run `cortex --help` any time to see the 10 everyday core commands (`init`, `inbox`, `approve`, `decide`, `adr`, `lint`, `ci-check`, `doctor`, `tui`, `upgrade`), or `cortex --help --all` to see all 36 commands including team and advanced tools.

---

## 1. Teach Your Agent a New Rule (From Chat)

You rarely have to type rule commands by hand. Let your agent draft the rule, then confirm it in one second:

1. **In your AI coding tool (Claude Code, Cursor, Antigravity, OpenCode, or Pi):**
   Tell the agent: *"Remember this rule in Cortex: store all money amounts as integer minor units (cents), never floats."*
   The agent stages a quarantined (`PROVISIONAL`) candidate using `cortex_teach_rule` and prints a `mutation_id`.
2. **In your terminal:**
   ```bash
   # See all pending rules, grants, and draft ADRs in one place
   cortex inbox

   # Approve and make visible to cloud coding agents (prompts for a 4-digit PIN)
   # Omit `--sensitivity shareable` to keep a sensitive rule strictly local.
   cortex approve <MUTATION_ID> --sensitivity shareable
   ```

**Replacing an older rule?** Pass `--supersede <OLD_UID>` when approving so the old rule is retired cleanly and surfaced as a warning against old patterns:

```bash
cortex approve <MUTATION_ID> --supersede <OLD_UID> --sensitivity shareable
```

*(Prefer a quick one-liner without chat? Run `cortex decide --uid RULE-001 --title "..." --body "..." --reversibility two_way_door --sensitivity shareable`.)*

---

## 2. Write, Review, and Seal an ADR

Use an Architecture Decision Record (`docs/adr/`) for major, hard-to-reverse choices (schemas, auth boundaries, wire formats, major dependencies).

1. **Draft the ADR:**
   - **By hand:** `cortex adr new payment-ledger` creates a clean Markdown draft with a collision-safe ID.
   - **With your AI agent:** Ask it to run `cortex_steelman_challenge` first (which checks your constitution, past ADRs, and previously rejected alternatives for blind spots), then draft the file in `docs/adr/`.
2. **Seal it in your terminal:**
   ```bash
   git add docs/adr/ADR-*.md
   cortex adr stamp --staged
   ```
   CORTEX-OS shows a review card, asks for your 4-digit PIN, writes the integrity stamp, and syncs local memory immediately.

*(For multi-person teams using maintainer SSH signatures, amendments, or conflict declarations, see [CI & Teams](./ci-and-teams.md).)*

---

## 3. Audit Existing ADRs Without Changing Your Repo

If your repository already has standard Markdown ADRs (Nygard or MADR format in `docs/adr/`, `docs/decisions/`, `doc/adr/`, `doc/architecture/decisions/`, `docs/architecture-decisions/`, `docs/architecture/decisions/`, `docs/decision_records/`, or `adr/`), you can audit them read-only before running `cortex init`:

```bash
# Check for broken file paths, broken links, duplicate numbers, and status drift (0 repo writes)
cortex adr health --vanilla

# Build a self-contained static HTML portal to browse your ADRs in a browser
cortex adr site --vanilla --out ./adr-portal
```

When you are ready to make those ADRs active in AI agent memory:

```bash
cortex init --target claude
cortex adr import --sensitivity shareable
git add docs/adr && cortex adr stamp --staged
```

---

## 4. Turn an ADR Into a CI Rule (Executable ADRs)

Connect any structural code rule in `.cortex/rules/*.yml` to the ADR it enforces by adding `enforces: [ADR-UID]`:

```yaml
# .cortex/rules/no-float-money.yml
id: NO-FLOAT-FOR-MONEY
language: TypeScript
severity: error
sensitivity: public
epistemic_status: HUMAN_VERIFIED
enforces: ["ADR-0001"]   # Links this CI rule back to ADR-0001
message: "Store currency as integer minor units (cents), never floats."
rule:
  pattern: "parseFloat($AMOUNT)"
```

Verify the link locally and in CI:

```bash
# Validate rule YAML and check ADR health (shows Enforced in CI counts)
cortex rules lint
cortex adr health

# Run the fast local linter on your working tree
cortex lint --diff

# Run the stateless PR gate with governing-ADR SARIF output for GitHub Code Scanning
cortex ci-check --tier 1 --base HEAD~1 --head HEAD --sarif-out results.sarif
```

Once linked, enforced ADRs display **`Enforced in CI`** (or **`Advisory`** for warning-level rules) badges in `cortex adr site`, `cortex adr health`, and `cortex ui`, and rule links appear in both `cortex ui` and `cortex tui`.

---

## 5. Handle a Blocked Hook or Grant Temporary Access

If a live hook blocks your agent from touching a protected file (like a CI workflow in `.github/workflows/`) or running a restricted command:

1. **The agent requests scoped access** via `cortex_request_access` (which stages a pending request—never auto-approved).
2. **You review and grant it once in your terminal:**
   ```bash
   # Inspect pending requests
   cortex inbox

   # Approve for a single use (prompts for a 4-digit PIN)
   cortex grant approve <REQUEST_ID> --once
   ```
   > [!NOTE]
   > Core safety files (`.claude/`, `.cortex/`, `AGENTS.md`) can never be unlocked for an agent—edit those yourself. Secret files like `.env*` stay blocked by default and require explicit one-time break-glass confirmation (`--ack-secret-risk`) only when truly needed.
3. **Prefer a visual dashboard?**
   - Terminal UI: `cortex tui` (6 tabs: Overview, Approval Queue, Rules & ADRs, Violations & Costs, Grants, Shadow Candidates)
   - Local browser UI: `cortex ui` (loopback-only web console with review drawer and ADR Health enforcement badges)

---

## 6. Check Health and Upgrade Cleanly

Keep your workstation healthy with three fast commands:

```bash
# Check environment, hooks, daemon, model weights, and ADR health
cortex doctor

# Lint ADRs, rules, policy lock, and uncommitted changes
cortex lint --diff

# Review everything waiting for your approval
cortex inbox
```

After installing a newer `cortex` release binary, run this once inside each managed repository to refresh managed templates and restart the background daemon cleanly (then reload any open IDE window so its MCP server picks up the new binary):

```bash
cortex upgrade --restart-service
```

---

## Need More Detail?

- **GitHub Actions CI, multi-sig teams & troubleshooting:** [CI & Teams](./ci-and-teams.md)
- **Full 46-command CLI reference & MCP tools:** [Features & Full CLI Reference](./internals/features-and-cli-guide.md)
- **Deep internals, threat model & specs:** [Documentation Index](./README.md)
