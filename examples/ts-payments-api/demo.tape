# 25-second offline CORTEX-OS showcase on the TypeScript payments example.
# Run from the repository root: `vhs examples/ts-payments-api/demo.tape`

Output docs/assets/ts-payments-demo.gif

Require cortex
Require git
Require ssh-keygen

Set Shell "bash"
Set FontSize 15
Set Width 1200
Set Height 680
Set Padding 20
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms

Hide
Type "rm -rf /tmp/ts-payments-demo /tmp/ts-payments-demo-key /tmp/ts-payments-demo-key.pub"
Enter
Type "cp -R examples/ts-payments-api /tmp/ts-payments-demo && cd /tmp/ts-payments-demo"
Enter
Type "mkdir -p .cortex _genesis && mv rules .cortex/rules && mv constitution.yaml _genesis/constitution.yaml && rm -rf workflows"
Enter
Type "git init -q -b main && git config user.name 'Demo' && git config user.email 'demo@example.com'"
Enter
Type "ssh-keygen -q -t ed25519 -N '' -f /tmp/ts-payments-demo-key"
Enter
Type "printf 'version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n\n[[maintainers]]\nid = \"demo-maintainer\"\nrole = \"lead\"\nscopes = [\"**\"]\npubkey = \"%s\"\n\n[[approval_policies]]\nname = \"default-policy\"\nmin_quorum = 1\nveto_roles = [\"security\"]\n' \"$(cat /tmp/ts-payments-demo-key.pub)\" > _genesis/maintainers.toml"
Enter
Type "clear"
Enter
Show

# 0-6s: Zero-write vanilla ADR audit (< 100 ms, 0 writes)
Type "# 1. Zero-write vanilla ADR health check on TypeScript repo"
Enter
Type "cortex adr health --vanilla"
Enter
Sleep 3s

Hide
Type "git add docs/adr _genesis/maintainers.toml && cortex adr stamp --staged --no-db --allow-restamp --signer demo-maintainer --sign-key /tmp/ts-payments-demo-key >/dev/null && git add . && git commit -q -m 'init: sealed ADRs'"
Enter
Type "git switch -q -c feat/float-bug"
Enter
Show

# 6-15s: Introduce parseFloat regression -> PR gate blocks citing ADR-0001
Type "# 2. Introduce a parseFloat() money regression and run stateless PR gate"
Enter
Type "printf '\nexport const badCents = (raw: string) => Math.round(parseFloat(raw) * 100);\n' >> src/routes/charges.ts"
Enter
Type "git add src/routes/charges.ts && git commit -q -m 'feat: parse float'"
Enter
Type "cortex ci-check --tier 1 --base main --head HEAD --no-ignore"
Enter
Sleep 4s

# 15-20s: Fix using integer cents -> passes exit 0
Type "# 3. Fix to integer cents -> PR gate passes"
Enter
Type "git checkout main -- src/routes/charges.ts && git add src/routes/charges.ts && git commit -q -m 'fix: integer cents only'"
Enter
Type "cortex ci-check --tier 1 --base main --head HEAD --no-ignore"
Enter
Sleep 3s

# 20-25s: Generate offline static ADR portal with Enforced in CI badges
Type "# 4. Generate offline static ADR portal with Enforced in CI badges"
Enter
Type "cortex adr site --out ./adr-portal"
Enter
Sleep 3s
