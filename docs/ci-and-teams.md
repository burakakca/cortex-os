# CI Governance & Team Setup

**Wire AI coding tools cleanly across your team, run the stateless Pull Request gate in GitHub Actions, lock policy baselines, and enable multi-maintainer approvals—without adding a cloud SaaS.**

- **Version & Schema SSOT:** See [Versioning & Release Architecture](./internals/versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).
- **Navigation:** [Home (`README.md`)](../README.md) · [How It Works](./how-it-works.md) · [Getting Started](./getting-started.md) · [Everyday Workflows](./everyday-workflows.md) · [Docs Index](./README.md)

---

## 1. Wiring AI Coding Tools Across a Shared Repo

Generate native hooks, MCP tool configs, and agent rules for one tool or all five at once:

```bash
# Single tool: antigravity | claude | cursor | opencode | pi
cortex init --target claude

# Mixed-tool team (safe for teammates who haven't installed cortex yet)
cortex init --target all --graceful-hooks
```

Helpful flags when rolling out to a shared repository:

| Flag | When to Use It |
| :--- | :--- |
| `--graceful-hooks` | Wraps generated hooks so teammates without `cortex` on `PATH` are never blocked while your team pilots adoption. |
| `--pin-bin` | Records the full path to `cortex` in generated hook and MCP configs if your IDE strips `~/.cargo/bin` or `~/.local/bin` from `PATH`. |
| `--profile lean` | Disables proactive Socratic coaching directives while keeping memory, Steelman checks, and live guardrails active. |
| `--git-hooks` | Installs workstation-local `.git/hooks/pre-commit` and `.git/hooks/pre-push` guards running `cortex ci-check --tier 1` (untracked in Git). |
| `--contributor` | Hydrates local memory for external OSS contributors without touching tracked governance files or requiring maintainer keys. |

*(For exact per-tool file layouts, sandbox profiles, and enterprise `--target gemini-legacy`, see [Integrations, CI Governance & Isolation](./internals/integrations-and-isolation.md).)*

---

## 2. Pull Request Gate in GitHub Actions (`cortex ci-check`)

`cortex ci-check --tier 1` is a **stateless, zero-database, zero-model** PR gate (`< 120 MB` memory) that runs in seconds on standard GitHub Actions runners. On every PR it:

1. Loads rules strictly from the trusted **base branch** (so an untrusted PR cannot weaken rules to make itself green).
2. Blocks net-new structural rule violations in `.cortex/rules/*.yml` while tolerating pre-existing legacy code you moved or renamed.
3. Blocks net-new inline suppression comments (`// ast-grep-ignore`, `// cortex-ignore`) and unauthorized edits to protected governance paths.
4. Attributes every violation back to its governing ADR (`enforces: [ADR-UID]`) in terminal logs and **GitHub Code Scanning (`SARIF 2.1.0`)**.

### Quickest Setup: 5-Line GitHub Action (`burakakca/cortex-os@v3.24.0`)

Add the composite action ([`action.yml`](../action.yml)) to any repository—it installs the SHA-256-verified release binary, resolves the PR merge-base automatically, enforces `--no-ignore`, and optionally uploads `SARIF 2.1.0` to GitHub Code Scanning:

```yaml
# .github/workflows/cortex-pr-gate.yml
name: Cortex PR Gate

on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]

permissions:
  contents: read
  security-events: write

jobs:
  tier1-ast-gate:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
        with: { fetch-depth: 0, filter: blob:none }
      - uses: burakakca/cortex-os@v3.24.0
        with:
          upload-sarif: "true"
```

> [!TIP]
> **Running on `ubuntu-22.04` or need isolated container execution?** Binary mode targets `ubuntu-24.04` (`glibc >= 2.39`) and macOS runners. Pass a digest-pinned static musl container image via `image: ghcr.io/burakakca/cortex-ci:v3.24.0-musl@sha256:<64-hex>` to run inside `--network=none --read-only --cap-drop=ALL --memory=192m`.

<details>
<summary>Manual / custom runner workflow (explicit <code>install.sh</code> + <code>cortex ci-check</code>)</summary>

```yaml
# .github/workflows/cortex-ci.yml
name: Cortex PR Gate

on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]

permissions:
  contents: read
  security-events: write

jobs:
  tier1-ast-gate:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0
          filter: blob:none

      - name: Install cortex
        run: curl -fsSL https://raw.githubusercontent.com/burakakca/cortex-os/main/scripts/install.sh | sh

      - name: Run Tier 1 PR gate
        run: |
          cortex ci-check \
            --tier 1 \
            --base "${{ github.event.pull_request.base.sha }}" \
            --head "${{ github.event.pull_request.head.sha }}" \
            --no-ignore \
            --sarif-out results.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('results.sarif') != ''
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: results.sarif
```

</details>

> [!TIP]
> **Partial clones (`filter: blob:none`) work fast:** `cortex ci-check` fetches only the base/head blobs touched by the PR—just keep `fetch-depth: 0` (shallow clones lack merge-base history).
>
> **Need multi-hop call-graph reachability in CI?** Opt into `cortex ci-check --tier 2` with SCIP artifacts to detect newly introduced unauthenticated paths from public entrypoints to sensitive sinks (see [Integrations & Isolation](./internals/integrations-and-isolation.md)).

### Legitimate Changes to Protected Governance Files
When a PR intentionally updates `.cortex/rules/`, `_genesis/constitution.yaml`, or `policy.lock.json`, `cortex ci-check` blocks by default so automated changes cannot slip through unnoticed. After human maintainer review, pass `--policy-approved` (typically wired in CI to a maintainer-controlled PR label such as `cortex:policy-approved`).

---

## 3. Scaling to a Team: Policy Locks & Maintainer Approvals

Start solo with zero extra ceremony. When your team wants cryptographic accountability, add two opt-in Git-tracked files:

### Step A: Lock Policy Baselines (`policy.lock.json`)
`policy.lock.json` seals checksums of your constitution, rules, critic packs, and security controls so no PR can silently downgrade a rule from `error` to `warning` or remove a protected path:

```bash
# Create or refresh policy.lock.json with a preset rigor template (strict | balanced | startup)
cortex init --template balanced --write-policy-lock

# Protect additional sensitive folders (e.g., database migrations or Terraform)
cortex policy protect add "migrations/**" --tier 2a
cortex policy protect add "infra/prod/**" --tier 1

# Inspect or verify the active policy lock
cortex policy show
cortex policy verify
```

Have multiple repositories under one organization? Pass `--parent-policy /path/to/org-policy.yaml` so individual repos can tighten rules further but can never weaken below the organization floor.

### Step B: Enable Maintainer SSH Keys, Scopes & Multi-Sig ADRs (`_genesis/maintainers.toml`)
Add `_genesis/maintainers.toml` listing each maintainer's SSH public key, role (such as `security` or `staff`), and folder scopes:

```toml
version = "1"

[[maintainers]]
id = "alice"
role = "security"
scopes = ["**"]
pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... alice@example.com"

[[maintainers]]
id = "bob"
role = "backend"
scopes = ["services/billing/**", "migrations/**"]
pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... bob@example.com"

[[approval_policies]]
name = "billing-and-auth"
path_globs = ["services/billing/**", "auth/**"]
risk_tags = ["security", "one_way_door"]
min_quorum = 2
required_roles = ["security"]
veto_roles = ["security"]
```

Once `_genesis/maintainers.toml` is committed and sealed into `policy.lock.json`:
- **No unsigned shortcuts:** Even for 1-person quorum decisions, terminal PIN alone is no longer enough—every Git ADR seal (`cortex adr stamp`) requires a valid maintainer SSH signature, and HITL rule approvals require either a maintainer SSH signature or a registered hardware passkey in `cortex ui`.
- **Multi-sig ADR co-signing:** Each required maintainer signs the staged ADR with their SSH key:
  ```bash
  # First maintainer signs and commits
  git add docs/adr/ADR-20261228-1A2B3C-ledger.md
  cortex adr stamp --staged --signer alice --sign-key ~/.ssh/id_ed25519

  # Second maintainer co-signs cleanly in a stateless PR checkout (no local DB needed)
  git add docs/adr/ADR-20261228-1A2B3C-ledger.md
  cortex adr stamp --staged --no-db --signer bob --sign-key ~/.ssh/id_ed25519
  ```
- **Personal learning overlays stay private:** Teammates never edit `_genesis/constitution.yaml` to set their personal expertise profile—they run `cortex calibrate --personal`, which writes strictly to `~/.cortex/profile.yaml`.

*(For all 6 annotated YAML/TOML schemas, domain vetoes, lifecycle ledgers, and quorum rules, see [Team & Multi-Discipline Governance](./internals/team-and-multi-discipline-governance.md).)*

---

## 4. Background Daemon & Self-Hosted Team Sync (Optional)

- **Shared background daemon:** Run `cortex service install` to keep one lightweight local daemon (`launchd` on macOS, `systemd --user` on Linux) shared across all open editors and terminals (`cortex service status` / `cortex service restart` / `cortex service stop`).
- **Self-hosted encrypted sync:** Share non-local decisions across machines or teammates without a third-party cloud using the same binary:
  ```bash
  # On your own server (run `cortex --help --all` to see all relay/sync flags)
  cortex relay serve --host 127.0.0.1 --port 7744 --token-file ~/.cortex/relay-tokens

  # On developer laptops (local_only rules are never exported)
  cortex sync push --relay https://relay.internal.example --project-id my-service
  cortex sync pull --relay https://relay.internal.example --project-id my-service
  ```

---

## 5. Everyday Troubleshooting

| Symptom | Likely Cause | Fix (Run in Your Terminal) |
| :--- | :--- | :--- |
| **Hooks fail with `cortex: command not found` or wrong version** | Duplicate `cortex` binaries on `PATH`, or IDE hooks don't inherit `~/.cargo/bin`. | Run `which -a cortex` and remove stale copies, or run `cortex init --target <tool> --pin-bin`. |
| **Daemon offline or version mismatch after upgrading `cortex`** | Background service or open IDE MCP server is still running the older binary. | Run `cortex upgrade --restart-service`, then reload open IDE windows so MCP servers respawn. |
| **Approved rule or SCIP symbols don't appear in cloud agent** | Rules and SCIP indexes default to `local_only` for privacy. | Approve shareable rules with `--sensitivity shareable`, or run `cortex init --full-power` + `cortex scip index` for SCIP. Verify with `cortex doctor`. |
| **Upgrade created `*.cortex-merge` files** | You customized a managed template that also changed in a newer `cortex` release. | Review and resolve via `cortex upgrade --resolve <path>`, delete any leftover `.cortex-merge` file, and commit. |
| **Agent was blocked from editing a CI workflow or protected folder** | Live guardrails block protected paths by default. | Review the agent's request in `cortex inbox` and approve once with `cortex grant approve <REQUEST_ID> --once`. |
| **Not sure what's misconfigured** | Environment, lockfile, hook, or ADR drift. | Run `cortex doctor` (or `cortex lint --health`) for a guided list of exact next steps. |

---

## Deep Technical References

- **Full 46-command CLI & MCP reference:** [Features & Full CLI Reference](./internals/features-and-cli-guide.md)
- **Detailed harness layouts, OS sandboxes & full diagnostic matrix:** [Integrations, CI Governance & Isolation](./internals/integrations-and-isolation.md)
- **Annotated team schemas, multi-sig rules & policy lock internals:** [Team & Multi-Discipline Governance](./internals/team-and-multi-discipline-governance.md)
- **Planned single `.cortex/` repo layout:** [v4 Single `.cortex/` Directory Roadmap](./internals/v4-single-cortex-directory-roadmap.md)
