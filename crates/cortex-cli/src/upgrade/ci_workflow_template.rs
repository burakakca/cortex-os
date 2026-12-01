//! Embedded canonical `.github/workflows/cortex-ci.yml` template (`ADR-0001`, `L6`).
//!
//! Kept in a dedicated module so `upgrade/catalog.rs` never self-reads `.github/workflows/cortex-ci.yml`
//! from disk and stays within the idiomatic Rust non-test LOC budget.

#![forbid(unsafe_code)]

/// Canonical embedded `.github/workflows/cortex-ci.yml` template (stateless Tier-1 AST +
/// policy tamper gate and isolated Tier-2 SCIP assertion gate).
///
/// Image references MUST be configured via immutable digest-pinned repository variables
/// (`vars.CORTEX_CI_IMAGE` and `vars.CORTEX_SCIP_IMAGE` matching `<image>@sha256:<64-hex>`);
/// unset or unpinned values fail closed with `CHECKSUM_MISMATCH` (`exit 74`).
pub const CANONICAL_CORTEX_CI_YML: &str = r#"# File: .github/workflows/cortex-ci.yml
name: CORTEX-OS Architectural & Security CI Gate

on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]
  push:
    branches: [main]
  workflow_dispatch:
    inputs:
      run_tier2_scip:
        description: "Force Tier 2 SCIP cross-file assertion gate"
        required: false
        type: boolean
        default: true

permissions: {}

concurrency:
  group: cortex-ci-${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

env:
  # Configure immutable @sha256:<64-hex> digest-pinned images via repository variables.
  CORTEX_CI_IMAGE: ${{ vars.CORTEX_CI_IMAGE }}
  CORTEX_SCIP_IMAGE: ${{ vars.CORTEX_SCIP_IMAGE }}
  MI_PURGE_DELAY: "0"

jobs:
  tier1-ast-gate:
    name: "Tier 1: Stateless AST & Policy Tamper Gate (P95 < 15s CI / <= 8s local, <120 MB RSS)"
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      contents: read
      packages: read
      pull-requests: read
      security-events: write
    outputs:
      base_sha: ${{ steps.git_endpoints.outputs.base_sha }}
      head_sha: ${{ steps.git_endpoints.outputs.head_sha }}

    steps:
      - name: Checkout full commit graph with blobless filter (PATCH-V33-07)
        uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5
        with:
          fetch-depth: 0
          filter: blob:none

      - name: Verify non-shallow graph, hydrate endpoints, and scrub Git credentials
        id: git_endpoints
        shell: bash
        run: |
          set -euo pipefail
          GIT_DIR="$(git rev-parse --git-dir)"
          if [ -f "${GIT_DIR}/shallow" ]; then
            echo "::error::CORTEX_ERR_SHALLOW_REPO: shallow clone cannot compute merge-base or renames" >&2
            exit 64
          fi

          if [ "${{ github.event_name }}" = "pull_request" ] && [ -n "${{ github.event.pull_request.base.sha }}" ]; then
            BASE_REF="${{ github.event.pull_request.base.sha }}"
            HEAD_SHA="$(git rev-parse HEAD^2 2>/dev/null || echo "${{ github.event.pull_request.head.sha }}")"
            MERGE_BASE="$(git merge-base "$BASE_REF" "$HEAD_SHA")"
          else
            # Fallback for push events on main / workflow_dispatch
            HEAD_SHA="${{ github.sha }}"
            MERGE_BASE="${{ github.event.before }}"
            if [ -z "$MERGE_BASE" ] || [ "$MERGE_BASE" = "0000000000000000000000000000000000000000" ] || ! git cat-file -e "${MERGE_BASE}^{commit}" 2>/dev/null; then
              MERGE_BASE="$(git rev-parse "${HEAD_SHA}^1" 2>/dev/null || echo "$HEAD_SHA")"
            fi
          fi

          echo "base_sha=${MERGE_BASE}" >> "$GITHUB_OUTPUT"
          echo "head_sha=${HEAD_SHA}" >> "$GITHUB_OUTPUT"

          mkdir -p .cortex-ci-tmp

          # Hydrate promisor blobs on private repos while Git credentials are active,
          # compute two-endpoint rename map with unquoted UTF-8 paths ([SERAPH-S4-04])
          git -c core.quotePath=false diff -M70% --name-status --diff-filter=R "$MERGE_BASE" "$HEAD_SHA" \
            > .cortex-ci-tmp/rename-map.tsv
          git -c core.quotePath=false diff --name-only "$MERGE_BASE" "$HEAD_SHA" \
            > .cortex-ci-tmp/changed-files.txt

          git archive "$MERGE_BASE" >/dev/null
          git archive "$HEAD_SHA" >/dev/null

          # Materialize clean read-only --base policy tree outside writable workspace (`#11`, `#56`)
          if [ -L .cortex-ci-tmp ] || [ -L .cortex-ci-tmp/base-policy ]; then
            echo "::error::POLICY_TAMPER_DETECTED: symlinked .cortex-ci-tmp directory" >&2
            exit 78
          fi
          chmod -R u+w .cortex-ci-tmp/base-policy 2>/dev/null || true
          rm -rf .cortex-ci-tmp/base-policy
          mkdir -p .cortex-ci-tmp/base-policy
          if git ls-tree -r "$MERGE_BASE" -- .cortex _cortex _genesis .cortex-pack policy.lock.json | grep -Eq '^120000 '; then
            echo "::error::POLICY_TAMPER_DETECTED: symlinked policy entry in MERGE_BASE" >&2
            exit 78
          fi
          for policy_path in .cortex/rules _cortex/decisions _genesis/constitution.yaml _genesis/maintainers.toml .cortex-pack policy.lock.json; do
            if git cat-file -e "${MERGE_BASE}:${policy_path}" 2>/dev/null; then
              git archive "$MERGE_BASE" "$policy_path" | tar --no-same-owner --no-same-permissions -x -C .cortex-ci-tmp/base-policy
            fi
          done
          chmod -R a-w .cortex-ci-tmp/base-policy
          # Immediately scrub persisted GitHub auth headers before any container or PR code runs
          git config --local --unset-all http.https://github.com/.extraheader || true

      - name: Enforce --base Policy Tamper Lock (POLICY_TAMPER_DETECTED)
        shell: bash
        env:
          HAS_POLICY_APPROVAL: ${{ (github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:policy-approved')) || (github.event_name == 'push' && (github.ref == 'refs/heads/main' || github.ref == 'refs/heads/master')) }}
        run: |
          set -euo pipefail
          BASE_SHA="${{ steps.git_endpoints.outputs.base_sha }}"
          HEAD_SHA="${{ steps.git_endpoints.outputs.head_sha }}"

          TAMPER_FILES="$(git -c core.quotePath=false diff --no-renames --name-only "$BASE_SHA" "$HEAD_SHA" -- \
            ':(icase).cortex' ':(icase).cortex/**' ':(icase)**/.cortex' ':(icase)**/.cortex/**' \
            ':(icase)_cortex' ':(icase)_cortex/**' ':(icase)**/_cortex' ':(icase)**/_cortex/**' \
            ':(icase)_genesis' ':(icase)_genesis/**' ':(icase)**/_genesis' ':(icase)**/_genesis/**' \
            ':(icase).agents' ':(icase).agents/**' ':(icase)**/.agents' ':(icase)**/.agents/**' \
            ':(icase).agent' ':(icase).agent/**' ':(icase)**/.agent' ':(icase)**/.agent/**' \
            ':(icase)_agents' ':(icase)_agents/**' ':(icase)**/_agents' ':(icase)**/_agents/**' \
            ':(icase)_agent' ':(icase)_agent/**' ':(icase)**/_agent' ':(icase)**/_agent/**' \
            ':(icase).antigravity-plugin' ':(icase).antigravity-plugin/**' ':(icase)**/.antigravity-plugin' ':(icase)**/.antigravity-plugin/**' \
            ':(icase).gemini-plugin' ':(icase).gemini-plugin/**' ':(icase)**/.gemini-plugin' ':(icase)**/.gemini-plugin/**' \
            ':(icase).claude-plugin' ':(icase).claude-plugin/**' ':(icase)**/.claude-plugin' ':(icase)**/.claude-plugin/**' \
            ':(icase).gemini' ':(icase).gemini/**' ':(icase)**/.gemini' ':(icase)**/.gemini/**' \
            ':(icase)gemini-extension.json' ':(icase)**/gemini-extension.json' \
            ':(icase)GEMINI.md' ':(icase)**/GEMINI.md' \
            ':(icase)AGENTS.md' ':(icase)**/AGENTS.md' \
            ':(icase)CLAUDE.md' ':(icase)**/CLAUDE.md' \
            ':(icase).mcp.json' ':(icase)**/.mcp.json' \
            ':(icase).claude' ':(icase).claude/**' ':(icase)**/.claude' ':(icase)**/.claude/**' \
            ':(icase).cursor' ':(icase).cursor/**' ':(icase)**/.cursor' ':(icase)**/.cursor/**' \
            ':(icase).opencode' ':(icase).opencode/**' ':(icase)**/.opencode' ':(icase)**/.opencode/**' \
            ':(icase)opencode.json' ':(icase)**/opencode.json' \
            ':(icase)opencode.jsonc' ':(icase)**/opencode.jsonc' \
            ':(icase).pi' ':(icase).pi/**' ':(icase)**/.pi' ':(icase)**/.pi/**' \
            ':(icase).github/workflows/cortex-ci.yml' ':(icase)cortex-ci.yml' ':(icase)**/cortex-ci.yml' \
            ':(icase)profiles/.srt-settings.json' ':(icase).srt-settings.json' ':(icase)**/.srt-settings.json' \
            ':(icase)profiles/scip-macos-seatbelt.sb' ':(icase)scip-macos-seatbelt.sb' ':(icase)**/scip-macos-seatbelt.sb' \
            ':(icase)scripts/cortex-scip-linux-sandbox.sh' ':(icase)cortex-scip-linux-sandbox.sh' ':(icase)**/cortex-scip-linux-sandbox.sh' \
            ':(icase)scripts/cortex-orchestrate-guard.sh' ':(icase)cortex-orchestrate-guard.sh' ':(icase)**/cortex-orchestrate-guard.sh' \
            ':(icase)scripts/cortex-toolchain-install.sh' ':(icase)cortex-toolchain-install.sh' ':(icase)**/cortex-toolchain-install.sh' \
            ':(icase).cortex-pack' ':(icase).cortex-pack/**' ':(icase)**/.cortex-pack' ':(icase)**/.cortex-pack/**' ':(icase)*.cortex-pack' ':(icase)**/*.cortex-pack' \
            ':(icase)toolchains.lock.json' ':(icase)**/toolchains.lock.json' \
            ':(icase)policy.lock.json' ':(icase)**/policy.lock.json' \
            ':(icase).container-use' ':(icase).container-use/**' ':(icase)**/.container-use' ':(icase)**/.container-use/**' \
            ':(icase)ws_cap.token' ':(icase)**/ws_cap.token' \
            ':(icase)grants.key' ':(icase)**/grants.key' \
            ':(icase)snapshot.key' ':(icase)**/snapshot.key' \
            ':(icase)dek_keyring.json' ':(icase)**/dek_keyring.json' \
            ':(icase)webauthn_creds.json' ':(icase)**/webauthn_creds.json' \
            ':(icase)com.cortex.serve.plist' ':(icase)**/com.cortex.serve.plist' \
            ':(icase)cortex-serve.socket' ':(icase)**/cortex-serve.socket' \
            ':(icase)cortex-serve.service' ':(icase)**/cortex-serve.service' \
            ':(icase).netrc' ':(icase)**/.netrc' \
            ':(icase).npmrc' ':(icase)**/.npmrc' \
            ':(icase).pypirc' ':(icase)**/.pypirc' \
            ':(icase).git-credentials' ':(icase)**/.git-credentials' \
            ':(icase).cortex-ci-tmp' ':(icase).cortex-ci-tmp/**' \
            ':(icase).cortex-ci-out' ':(icase).cortex-ci-out/**' \
            ':(icase).cortex-tier2-out' ':(icase).cortex-tier2-out/**' \
            ':(icase).env' ':(icase).env.*' ':(icase)**/.env' ':(icase)**/.env.*' \
            ':(exclude,icase).env.example' ':(exclude,icase)**/.env.example' \
            ':(exclude,icase).env.sample' ':(exclude,icase)**/.env.sample' \
            ':(exclude,icase).env.template' ':(exclude,icase)**/.env.template' \
            ':(exclude,icase).env.dist' ':(exclude,icase)**/.env.dist' || true)"

          if [ -n "$TAMPER_FILES" ] && [ "${HAS_POLICY_APPROVAL}" != "true" ]; then
            echo "::error::POLICY_TAMPER_DETECTED: Protected policy/workflow/sandbox paths modified without CODEOWNERS + 'cortex:policy-approved' label:"
            echo "$TAMPER_FILES"
            exit 78
          fi

          # Quarantine unapproved external PR markdown asserting HUMAN_VERIFIED frontmatter (PATCH-V33-08)
          while IFS= read -r -d '' md_file; do
            [ -n "$md_file" ] || continue
            if git show "${HEAD_SHA}:${md_file}" 2>/dev/null | grep -Eq '^epistemic_status:\s*HUMAN_VERIFIED'; then
              if [ "${HAS_POLICY_APPROVAL}" != "true" ]; then
                echo "::warning file=${md_file}::External PR frontmatter HUMAN_VERIFIED downgraded to PROVISIONAL quarantine"
              fi
            fi
          done < <(git -c core.quotePath=false diff -z --name-only "$BASE_SHA" "$HEAD_SHA" -- ':(icase)_cortex/decisions/**/*.md' ':(icase)docs/adr/**/*.md' || true)

      - name: Run Stateless Tier 1 AST Gate (--network=none --read-only, --no-ignore)
        shell: bash
        env:
          HAS_POLICY_APPROVAL: ${{ (github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:policy-approved')) || (github.event_name == 'push' && (github.ref == 'refs/heads/main' || github.ref == 'refs/heads/master')) }}
          HAS_SUPPRESSION_APPROVAL: ${{ github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:suppression-approved') }}
          GHCR_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          set -euo pipefail
          BASE_SHA="${{ steps.git_endpoints.outputs.base_sha }}"
          HEAD_SHA="${{ steps.git_endpoints.outputs.head_sha }}"
          mkdir -p .cortex-ci-out
          APPROVAL_FLAGS=()
          if [ "${HAS_POLICY_APPROVAL}" = "true" ]; then
            APPROVAL_FLAGS+=(--policy-approved)
          fi
          if [ "${HAS_SUPPRESSION_APPROVAL}" = "true" ]; then
            APPROVAL_FLAGS+=(--suppression-approved)
          fi

          if ! printf '%s' "${CORTEX_CI_IMAGE}" | grep -Eq '^[^[:space:]@]+@sha256:[0-9a-f]{64}$'; then
            echo "::error::CHECKSUM_MISMATCH: CORTEX_CI_IMAGE must be pinned to an immutable @sha256:<64-hex> digest" >&2
            exit 74
          fi

          if [[ "${CORTEX_CI_IMAGE}" == ghcr.io/* ]] && [ -n "${GHCR_TOKEN:-}" ]; then
            GHCR_LOGGED_IN=0
            cleanup_ghcr() {
              if [ "${GHCR_LOGGED_IN}" -eq 1 ]; then
                docker logout ghcr.io >/dev/null 2>&1 || true
                GHCR_LOGGED_IN=0
              fi
            }
            trap cleanup_ghcr EXIT
            printf '%s' "${GHCR_TOKEN}" | docker login ghcr.io -u "${GITHUB_ACTOR}" --password-stdin
            GHCR_LOGGED_IN=1
            docker pull "${CORTEX_CI_IMAGE}"
            cleanup_ghcr
            trap - EXIT
          fi
          unset GHCR_TOKEN

          # Enforce stateless offline analysis: base policies mounted :ro, output owned by runner UID/GID, no network
          docker run --rm \
            --network=none \
            --read-only \
            --cap-drop=ALL \
            --security-opt=no-new-privileges:true \
            --user "$(id -u):$(id -g)" \
            --memory=192m \
            --tmpfs /tmp:rw,noexec,nosuid,size=64m \
            -v "${PWD}:/workspace:ro" \
            -v "${PWD}/.cortex-ci-tmp/base-policy:/policy-base:ro" \
            -v "${PWD}/.cortex-ci-tmp/rename-map.tsv:/run-meta/rename-map.tsv:ro" \
            -v "${PWD}/.cortex-ci-out:/out:rw" \
            -e MI_PURGE_DELAY=0 \
            "${CORTEX_CI_IMAGE}" \
            ci-check \
              --tier 1 \
              --base "$BASE_SHA" \
              --head "$HEAD_SHA" \
              --policy-dir /policy-base \
              --rename-map /run-meta/rename-map.tsv \
              --max-fanout-files 200 \
              --min-ast-nodes 15 \
              --min-normalized-tokens 25 \
              --no-ignore \
              ${APPROVAL_FLAGS[@]+"${APPROVAL_FLAGS[@]}"} \
              --sarif-out /out/cortex-tier1.sarif
      - name: Upload Tier 1 SARIF Results
        if: always() && hashFiles('.cortex-ci-out/cortex-tier1.sarif') != ''
        uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4
        with:
          sarif_file: .cortex-ci-out/cortex-tier1.sarif
          category: cortex-tier1-ast

  tier2-scip-deep-gate:
    name: "Tier 2: Isolated SCIP Path Assertion Gate (>=16 GB RAM, P95 < 90s)"
    needs: [tier1-ast-gate]
    if: >-
      (github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:tier2-scip')) ||
      (github.event_name == 'workflow_dispatch' && inputs.run_tier2_scip)
    # Standard GitHub-hosted runner (ubuntu-latest); increase if repo SCIP indexing needs larger runner
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions:
      contents: read
      packages: read
      pull-requests: read
      security-events: write

    steps:
      - name: Checkout full commit graph with blobless filter
        uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5
        with:
          fetch-depth: 0
          filter: blob:none

      - name: Materialize detached BASE/HEAD shadow worktrees, trusted BASE sandbox script, scrub credentials & warm caches
        env:
          BASE_SHA: ${{ needs.tier1-ast-gate.outputs.base_sha }}
          HEAD_SHA: ${{ needs.tier1-ast-gate.outputs.head_sha }}
        shell: bash
        run: |
          set -euo pipefail
          TIER2_TMP="${RUNNER_TEMP}/cortex-tier2"
          chmod -R u+w "${TIER2_TMP}/base-policy" 2>/dev/null || true
          rm -rf "${TIER2_TMP}"
          mkdir -p "${TIER2_TMP}"/{base,head,out-base,out-head,cache,base-policy}
          mkdir -p .cortex-tier2-out

          git worktree add --detach "${TIER2_TMP}/base" "$BASE_SHA"
          git worktree add --detach "${TIER2_TMP}/head" "$HEAD_SHA"

          # Materialize base policy and trusted sandbox runner STRICTLY from BASE_SHA (never untrusted PR HEAD)
          if git ls-tree -r "$BASE_SHA" -- .cortex _cortex _genesis .cortex-pack policy.lock.json scripts/cortex-scip-linux-sandbox.sh | grep -Eq '^120000 '; then
            echo "::error::POLICY_TAMPER_DETECTED: symlinked policy or SCIP sandbox script in BASE_SHA" >&2
            exit 78
          fi
          for policy_path in .cortex/rules _cortex/decisions _genesis/constitution.yaml _genesis/maintainers.toml .cortex-pack policy.lock.json; do
            if git cat-file -e "${BASE_SHA}:${policy_path}" 2>/dev/null; then
              git archive "$BASE_SHA" "$policy_path" | tar --no-same-owner --no-same-permissions -x -C "${TIER2_TMP}/base-policy"
            fi
          done
          chmod -R a-w "${TIER2_TMP}/base-policy"
          git show "${BASE_SHA}:scripts/cortex-scip-linux-sandbox.sh" > "${TIER2_TMP}/trusted-scip-sandbox.sh"
          chmod 0700 "${TIER2_TMP}/trusted-scip-sandbox.sh"
          # Immediately scrub persisted GitHub auth headers BEFORE any dependency fetch / build hooks
          git config --local --unset-all http.https://github.com/.extraheader || true

          # Hydrate Rust/Node dependencies into isolated CI cache dirs BEFORE offline SCIP cut
          if [ -f "${TIER2_TMP}/base/Cargo.toml" ]; then
            CARGO_HOME="${TIER2_TMP}/cache/cargo" cargo fetch --locked --manifest-path "${TIER2_TMP}/base/Cargo.toml"
          fi
          if [ -f "${TIER2_TMP}/head/Cargo.toml" ]; then
            CARGO_HOME="${TIER2_TMP}/cache/cargo" cargo fetch --locked --manifest-path "${TIER2_TMP}/head/Cargo.toml"
          fi
          if [ -f "${TIER2_TMP}/head/pnpm-lock.yaml" ]; then
            PNPM_HOME="${TIER2_TMP}/cache/pnpm" pnpm fetch --frozen-lockfile --dir "${TIER2_TMP}/head"
          fi

      - name: Generate BASE & HEAD SCIP artifacts via BASE-pinned isolated sandbox (--ci-ephemeral --offline)
        env:
          CI: "true"
          NODE_OPTIONS: "--max-old-space-size=8192"
          GHCR_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        shell: bash
        run: |
          set -euo pipefail
          TIER2_TMP="${RUNNER_TEMP}/cortex-tier2"
          if ! printf '%s' "${CORTEX_SCIP_IMAGE}" | grep -Eq '^[^[:space:]@]+@sha256:[0-9a-f]{64}$'; then
            echo "::error::CHECKSUM_MISMATCH: CORTEX_SCIP_IMAGE must be pinned to an immutable @sha256:<64-hex> digest" >&2
            exit 74
          fi

          if [[ "${CORTEX_SCIP_IMAGE}" == ghcr.io/* ]] && [ -n "${GHCR_TOKEN:-}" ]; then
            GHCR_LOGGED_IN=0
            cleanup_ghcr() {
              if [ "${GHCR_LOGGED_IN}" -eq 1 ]; then
                docker logout ghcr.io >/dev/null 2>&1 || true
                GHCR_LOGGED_IN=0
              fi
            }
            trap cleanup_ghcr EXIT
            printf '%s' "${GHCR_TOKEN}" | docker login ghcr.io -u "${GITHUB_ACTOR}" --password-stdin
            GHCR_LOGGED_IN=1
            docker pull "${CORTEX_SCIP_IMAGE}"
            cleanup_ghcr
            trap - EXIT
          fi
          unset GHCR_TOKEN

          "${TIER2_TMP}/trusted-scip-sandbox.sh" \
            --ci-ephemeral \
            --offline \
            --worktree "${TIER2_TMP}/base" \
            --cargo-home "${TIER2_TMP}/cache/cargo" \
            --scip-out "${TIER2_TMP}/out-base/base.scip"

          "${TIER2_TMP}/trusted-scip-sandbox.sh" \
            --ci-ephemeral \
            --offline \
            --worktree "${TIER2_TMP}/head" \
            --cargo-home "${TIER2_TMP}/cache/cargo" \
            --scip-out "${TIER2_TMP}/out-head/head.scip"

      - name: Run Stateless Tier 2 SCIP Gate (--base-scip & --head-scip)
        shell: bash
        env:
          HAS_POLICY_APPROVAL: ${{ github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:policy-approved') }}
          HAS_SUPPRESSION_APPROVAL: ${{ github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:suppression-approved') }}
          GHCR_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          set -euo pipefail
          BASE_SHA="${{ needs.tier1-ast-gate.outputs.base_sha }}"
          HEAD_SHA="${{ needs.tier1-ast-gate.outputs.head_sha }}"
          TIER2_TMP="${RUNNER_TEMP}/cortex-tier2"
          mkdir -p .cortex-tier2-out
          APPROVAL_FLAGS=()
          if [ "${HAS_POLICY_APPROVAL}" = "true" ]; then
            APPROVAL_FLAGS+=(--policy-approved)
          fi
          if [ "${HAS_SUPPRESSION_APPROVAL}" = "true" ]; then
            APPROVAL_FLAGS+=(--suppression-approved)
          fi

          if ! printf '%s' "${CORTEX_CI_IMAGE}" | grep -Eq '^[^[:space:]@]+@sha256:[0-9a-f]{64}$'; then
            echo "::error::CHECKSUM_MISMATCH: CORTEX_CI_IMAGE must be pinned to an immutable @sha256:<64-hex> digest" >&2
            exit 74
          fi

          if [[ "${CORTEX_CI_IMAGE}" == ghcr.io/* ]] && [ -n "${GHCR_TOKEN:-}" ]; then
            GHCR_LOGGED_IN=0
            cleanup_ghcr() {
              if [ "${GHCR_LOGGED_IN}" -eq 1 ]; then
                docker logout ghcr.io >/dev/null 2>&1 || true
                GHCR_LOGGED_IN=0
              fi
            }
            trap cleanup_ghcr EXIT
            printf '%s' "${GHCR_TOKEN}" | docker login ghcr.io -u "${GITHUB_ACTOR}" --password-stdin
            GHCR_LOGGED_IN=1
            docker pull "${CORTEX_CI_IMAGE}"
            cleanup_ghcr
            trap - EXIT
          fi
          unset GHCR_TOKEN

          docker run --rm \
            --network=none \
            --read-only \
            --cap-drop=ALL \
            --security-opt=no-new-privileges:true \
            --user "$(id -u):$(id -g)" \
            --tmpfs /tmp:rw,noexec,nosuid,size=128m \
            -v "${PWD}:/workspace:ro" \
            -v "${TIER2_TMP}/base-policy:/policy-base:ro" \
            -v "${TIER2_TMP}/out-base/base.scip:/scip/base.scip:ro" \
            -v "${TIER2_TMP}/out-head/head.scip:/scip/head.scip:ro" \
            -v "${PWD}/.cortex-tier2-out:/out:rw" \
            -e MI_PURGE_DELAY=0 \
            "${CORTEX_CI_IMAGE}" \
            ci-check \
              --tier 2 \
              --base "$BASE_SHA" \
              --head "$HEAD_SHA" \
              --policy-dir /policy-base \
              --base-scip /scip/base.scip \
              --head-scip /scip/head.scip \
              --no-ignore \
              ${APPROVAL_FLAGS[@]+"${APPROVAL_FLAGS[@]}"} \
              --sarif-out /out/cortex-tier2.sarif
      - name: Upload Tier 2 SARIF Results
        if: always() && hashFiles('.cortex-tier2-out/cortex-tier2.sarif') != ''
        uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4
        with:
          sarif_file: .cortex-tier2-out/cortex-tier2.sarif
          category: cortex-tier2-scip
"#;
