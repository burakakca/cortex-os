# `ts-payments-api` — TypeScript Executable ADR Showcase

A minimal, self-contained TypeScript payments API demonstrating CORTEX-OS outside Rust—deployed live at the **[Static ADR Demo Portal](https://burakakca.github.io/cortex-os/)** *(and zero-write [vanilla preview](https://burakakca.github.io/cortex-os/vanilla/))* via GitHub Pages:

- **3 ADRs (`docs/adr/`):** integer minor units (`ADR-0001`), parameterized SQL (`ADR-0002`), and charge idempotency keys (`ADR-0003`, `depends_on: [ADR-0001]`).
- **2 executable AST rules (`rules/`):** `NO-FLOAT-FOR-MONEY` (`enforces: ["ADR-0001"]`) and `NO-RAW-SQL-INTERPOLATION` (`enforces: ["ADR-0002"]`).
- **1 starter constitution (`constitution.yaml`)** and a **5-line GitHub Actions workflow (`workflows/pr-gate.yml`)**.

> This directory intentionally stores `rules/`, `constitution.yaml`, and `workflows/` outside `.cortex/`, `_genesis/`, and `.github/workflows/` so it does not interfere with the parent `cortex-os` repository's own policy lockfile. Always copy it into a standalone temporary directory before running `cortex` commands.

---

## 60-Second Standalone Walkthrough

### 1. Stage a Standalone Git Repository

```bash
rm -rf /tmp/ts-payments-demo
cp -R examples/ts-payments-api /tmp/ts-payments-demo
cd /tmp/ts-payments-demo

mkdir -p .cortex _genesis .github/workflows
mv rules .cortex/rules
mv constitution.yaml _genesis/constitution.yaml
mv workflows/pr-gate.yml .github/workflows/pr-gate.yml
rmdir workflows

git init -b main
git config user.name "Demo Engineer"
git config user.email "demo@example.com"
```

### 2. Zero-Write Vanilla ADR Health Check (`< 100 ms`)

```bash
cortex adr health --vanilla
```

### 3. Seal the ADRs and Commit the Baseline

Stage `docs/adr` before the initial commit so `cortex adr stamp --staged` signs all three ADRs, either interactively in your terminal (4-digit PIN) or with an ephemeral maintainer key for CI/demo portals:

```bash
# Option A — Interactive terminal seal:
git add docs/adr && cortex adr stamp --staged
git add . && git commit -m "init: compliant TypeScript payments API with sealed ADRs"

# Option B — Non-interactive ephemeral SSH key seal (ideal for static demo portals):
ssh-keygen -q -t ed25519 -N "" -f /tmp/ts-payments-demo-key
PUBKEY="$(cat /tmp/ts-payments-demo-key.pub)"
cat > _genesis/maintainers.toml <<EOF
version = "1"
quorum_two_way_door = 1
quorum_one_way_door = 1

[[maintainers]]
id = "demo-maintainer"
role = "lead"
scopes = ["**"]
pubkey = "${PUBKEY}"

[[approval_policies]]
name = "default-policy"
min_quorum = 1
veto_roles = ["security"]
EOF
git add docs/adr _genesis/maintainers.toml
cortex adr stamp --staged --no-db --allow-restamp --signer demo-maintainer --sign-key /tmp/ts-payments-demo-key
git add .
git commit -m "init: compliant TypeScript payments API with sealed ADRs"
```

### 4. Watch CI Block a Floating-Point Regression Citing `ADR-0001`

```bash
git switch -c feat/quick-charge-bug
printf '\nexport function parseLegacyDollars(raw: string): number {\n  return Math.round(parseFloat(raw) * 100);\n}\n' >> src/routes/charges.ts
git add src/routes/charges.ts
git commit -m "feat: add quick float parser"

# Fails with [NO-FLOAT-FOR-MONEY / error] citing [enforces: ADR-0001]
cortex ci-check --tier 1 --base main --head HEAD --no-ignore
```

Revert the violating commit and verify `cortex lint --diff` and `cortex ci-check` pass:

```bash
git switch main
git branch -D feat/quick-charge-bug
cortex rules lint
cortex adr lint docs/adr
```

### 5. Build the Offline Static ADR Portal

```bash
cortex adr site --out ./adr-portal
# Open ./adr-portal/index.html in any browser:
#   - Green HUMAN_VERIFIED + ACTIVE cards
#   - "Enforced in CI" badges on ADR-0001 & ADR-0002
#   - Live "Depends on: ADR-0001" graph edge on ADR-0003
#   - Project Constitution axioms (AX-001..AX-003)
```

---

## Recording the Terminal Demo (`vhs`)

If [VHS](https://github.com/charmbracelet/vhs) is installed, render the 25-second terminal recording from the repository root:

```bash
vhs examples/ts-payments-api/demo.tape
```
