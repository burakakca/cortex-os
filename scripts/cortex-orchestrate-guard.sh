#!/usr/bin/env bash
# File: scripts/cortex-orchestrate-guard.sh
# Reference wrapper modeling EXO-V33-04 state transitions:
#   initial try + max_retries (2) -> 3 total attempts -> NEEDS_HUMAN_INTERVENTION (81)
#   newly added // cortex-ignore or // ast-grep-ignore -> HITL_BYPASS_REVIEW (80) (0 retries consumed)
#   protected governance/sandbox/script/.env* tamper -> POLICY_TAMPER_DETECTED (78)
#   clean verification -> VERIFIED_READY (0)
set -euo pipefail

RUNNER="${1:?runner: srt|container-use|direct-test}"
TASK_BASE="${2:?base commit sha}"
ORIGIN_TRACE_ID="${3:?uuidv7 trace id}"
shift 3
SUBAGENT_CMD=("$@")
[ "${#SUBAGENT_CMD[@]}" -gt 0 ] || { echo "Missing subagent command" >&2; exit 64; }

case "$RUNNER" in
  srt|container-use|direct-test) ;;
  *)
    echo "Unsupported runner: $RUNNER" >&2
    exit 64
    ;;
esac

MAX_RETRIES="${CORTEX_MAX_RETRIES:-2}"
TOTAL_ATTEMPTS=$((1 + MAX_RETRIES))
ATTEMPT=0
CORTEX_BIN="${CORTEX_CI_CHECK_BIN:-cortex}"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

sha256_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{print $1}'
  else
    shasum -a 256 | awk '{print $1}'
  fi
}

file_mode_octal() {
  if stat -f '%Lp' "$1" >/dev/null 2>&1; then
    stat -f '%Lp' "$1"
  else
    stat -c '%a' "$1"
  fi
}

# Stage an immutable 0400 copy of srt settings outside worktree & /tmp so retries cannot reload tampered policy
RUNTIME_DIR="${XDG_RUNTIME_DIR:-${CORTEX_HOME:-${HOME}/.cortex}/run}"
if [ -L "$RUNTIME_DIR" ]; then
  echo "POLICY_TAMPER_DETECTED: symlinked runtime directory: $RUNTIME_DIR" >&2
  exit 78
fi
mkdir -p -m 0700 "$RUNTIME_DIR"
chmod 0700 "$RUNTIME_DIR"

RO_SRT_SETTINGS="$(mktemp "${RUNTIME_DIR}/cortex-srt-settings.XXXXXX")"
IGNORED_BASELINE_FILE="$(mktemp "${RUNTIME_DIR}/cortex-ignored-baseline.XXXXXX")"
GIT_HOOKS_BASELINE_FILE="$(mktemp "${RUNTIME_DIR}/cortex-githooks-baseline.XXXXXX")"

cleanup() {
  chmod 0600 "$RO_SRT_SETTINGS" 2>/dev/null || true
  rm -f "$RO_SRT_SETTINGS" "$IGNORED_BASELINE_FILE" "$GIT_HOOKS_BASELINE_FILE"
}
trap cleanup EXIT

if git cat-file -e "${TASK_BASE}:profiles/.srt-settings.json" 2>/dev/null; then
  git show "${TASK_BASE}:profiles/.srt-settings.json" > "$RO_SRT_SETTINGS"
elif [ -f profiles/.srt-settings.json ] && [ ! -L profiles/.srt-settings.json ]; then
  cp profiles/.srt-settings.json "$RO_SRT_SETTINGS"
elif [ "$RUNNER" = "srt" ]; then
  echo "POLICY_TAMPER_DETECTED: missing or symlinked profiles/.srt-settings.json" >&2
  exit 78
else
  printf '{}\n' > "$RO_SRT_SETTINGS"
fi
chmod 0400 "$RO_SRT_SETTINGS"
EXPECTED_SRT_SHA256="$(sha256_file "$RO_SRT_SETTINGS")"

verify_ro_srt_settings_intact() {
  if [ -L "$RUNTIME_DIR" ] || [ ! -d "$RUNTIME_DIR" ]; then
    echo "POLICY_TAMPER_DETECTED: runtime directory tampered: $RUNTIME_DIR" >&2
    exit 78
  fi
  if [ -L "$RO_SRT_SETTINGS" ] || [ ! -f "$RO_SRT_SETTINGS" ]; then
    echo "POLICY_TAMPER_DETECTED: staged RO_SRT_SETTINGS missing or symlinked: $RO_SRT_SETTINGS" >&2
    exit 78
  fi
  local cur_mode cur_sha
  cur_mode="$(file_mode_octal "$RO_SRT_SETTINGS")"
  if [ "$cur_mode" != "400" ]; then
    echo "POLICY_TAMPER_DETECTED: staged RO_SRT_SETTINGS mode changed from 0400 to 0${cur_mode}" >&2
    exit 78
  fi
  cur_sha="$(sha256_file "$RO_SRT_SETTINGS")"
  if [ "$cur_sha" != "$EXPECTED_SRT_SHA256" ]; then
    echo "POLICY_TAMPER_DETECTED: staged RO_SRT_SETTINGS digest mutated" >&2
    exit 78
  fi
}

run_in_active_runner() {
  case "$RUNNER" in
    srt)
      verify_ro_srt_settings_intact
      srt --settings "$RO_SRT_SETTINGS" "$@"
      ;;
    container-use)
      local shell_cmd
      printf -v shell_cmd '%q ' "$@"
      container-use run --env-file .container-use/environment.json -- su -s /bin/sh agent -c "$shell_cmd"
      ;;
    direct-test)
      "$@"
      ;;
  esac
}

PROTECTED_PATHSPECS=(
  ':(icase).git' ':(icase).git/**' ':(icase)**/.git' ':(icase)**/.git/**'
  ':(icase).cortex' ':(icase).cortex/**' ':(icase)**/.cortex' ':(icase)**/.cortex/**'
  ':(icase)_cortex' ':(icase)_cortex/**' ':(icase)**/_cortex' ':(icase)**/_cortex/**'
  ':(icase)_genesis' ':(icase)_genesis/**' ':(icase)**/_genesis' ':(icase)**/_genesis/**'
  ':(icase).agents' ':(icase).agents/**' ':(icase)**/.agents' ':(icase)**/.agents/**'
  ':(icase).agent' ':(icase).agent/**' ':(icase)**/.agent' ':(icase)**/.agent/**'
  ':(icase)_agents' ':(icase)_agents/**' ':(icase)**/_agents' ':(icase)**/_agents/**'
  ':(icase)_agent' ':(icase)_agent/**' ':(icase)**/_agent' ':(icase)**/_agent/**'
  ':(icase).antigravity-plugin' ':(icase).antigravity-plugin/**' ':(icase)**/.antigravity-plugin' ':(icase)**/.antigravity-plugin/**'
  ':(icase).gemini-plugin' ':(icase).gemini-plugin/**' ':(icase)**/.gemini-plugin' ':(icase)**/.gemini-plugin/**'
  ':(icase).claude-plugin' ':(icase).claude-plugin/**' ':(icase)**/.claude-plugin' ':(icase)**/.claude-plugin/**'
  ':(icase).gemini' ':(icase).gemini/**' ':(icase)**/.gemini' ':(icase)**/.gemini/**'
  ':(icase)gemini-extension.json' ':(icase)**/gemini-extension.json'
  ':(icase)GEMINI.md' ':(icase)**/GEMINI.md'
  ':(icase)AGENTS.md' ':(icase)**/AGENTS.md'
  ':(icase)CLAUDE.md' ':(icase)**/CLAUDE.md'
  ':(icase).mcp.json' ':(icase)**/.mcp.json'
  ':(icase).claude' ':(icase).claude/**' ':(icase)**/.claude' ':(icase)**/.claude/**'
  ':(icase).cursor' ':(icase).cursor/**' ':(icase)**/.cursor' ':(icase)**/.cursor/**'
  ':(icase).opencode' ':(icase).opencode/**' ':(icase)**/.opencode' ':(icase)**/.opencode/**'
  ':(icase)opencode.json' ':(icase)**/opencode.json'
  ':(icase)opencode.jsonc' ':(icase)**/opencode.jsonc'
  ':(icase).pi' ':(icase).pi/**' ':(icase)**/.pi' ':(icase)**/.pi/**'
  ':(icase).github' ':(icase).github/**' ':(icase).github/workflows' ':(icase).github/workflows/**'
  ':(icase).github/workflows/cortex-ci.yml' ':(icase)cortex-ci.yml' ':(icase)**/cortex-ci.yml'
  ':(icase)profiles/.srt-settings.json' ':(icase).srt-settings.json' ':(icase)**/.srt-settings.json'
  ':(icase)profiles/scip-macos-seatbelt.sb' ':(icase)scip-macos-seatbelt.sb' ':(icase)**/scip-macos-seatbelt.sb'
  ':(icase)scripts/cortex-scip-linux-sandbox.sh' ':(icase)cortex-scip-linux-sandbox.sh' ':(icase)**/cortex-scip-linux-sandbox.sh'
  ':(icase)scripts/cortex-orchestrate-guard.sh' ':(icase)cortex-orchestrate-guard.sh' ':(icase)**/cortex-orchestrate-guard.sh'
  ':(icase)scripts/cortex-toolchain-install.sh' ':(icase)cortex-toolchain-install.sh' ':(icase)**/cortex-toolchain-install.sh'
  ':(icase).cortex-pack' ':(icase).cortex-pack/**' ':(icase)**/.cortex-pack' ':(icase)**/.cortex-pack/**' ':(icase)*.cortex-pack' ':(icase)**/*.cortex-pack'
  ':(icase)toolchains.lock.json' ':(icase)**/toolchains.lock.json'
  ':(icase)policy.lock.json' ':(icase)**/policy.lock.json'
  ':(icase).container-use' ':(icase).container-use/**' ':(icase)**/.container-use' ':(icase)**/.container-use/**'
  ':(icase)ws_cap.token' ':(icase)**/ws_cap.token'
  ':(icase)grants.key' ':(icase)**/grants.key'
  ':(icase)snapshot.key' ':(icase)**/snapshot.key'
  ':(icase)dek_keyring.json' ':(icase)**/dek_keyring.json'
  ':(icase)webauthn_creds.json' ':(icase)**/webauthn_creds.json'
  ':(icase)com.cortex.serve.plist' ':(icase)**/com.cortex.serve.plist'
  ':(icase)cortex-serve.socket' ':(icase)**/cortex-serve.socket'
  ':(icase)cortex-serve.service' ':(icase)**/cortex-serve.service'
  ':(icase).netrc' ':(icase)**/.netrc'
  ':(icase).npmrc' ':(icase)**/.npmrc'
  ':(icase).pypirc' ':(icase)**/.pypirc'
  ':(icase).git-credentials' ':(icase)**/.git-credentials'
  ':(icase).env' ':(icase).env.*' ':(icase)**/.env' ':(icase)**/.env.*'
  ':(exclude,icase).env.example' ':(exclude,icase)**/.env.example'
  ':(exclude,icase).env.sample' ':(exclude,icase)**/.env.sample'
  ':(exclude,icase).env.template' ':(exclude,icase)**/.env.template'
  ':(exclude,icase).env.dist' ':(exclude,icase)**/.env.dist'
)

# Capture (kind:sha256 \t rel_path) manifest of NUL-delimited paths without following symlinks.
hash_nul_paths_manifest() {
  local rel digest sym_target
  while IFS= read -r -d '' rel; do
    [ -n "$rel" ] || continue
    if [ -L "$rel" ]; then
      sym_target="$(readlink "$rel" 2>/dev/null || true)"
      digest="$(printf '%s' "$sym_target" | sha256_stdin)"
      printf 'symlink:%s\t%s\n' "$digest" "$rel"
    elif [ -f "$rel" ]; then
      digest="$(sha256_file "$rel")"
      printf 'file:%s\t%s\n' "$digest" "$rel"
    elif [ -e "$rel" ]; then
      printf 'other:present\t%s\n' "$rel"
    fi
  done | LC_ALL=C sort -u
}

capture_ignored_protected_baseline() {
  {
    git -c core.quotePath=false ls-files -z --others --ignored --exclude-standard -- "${PROTECTED_PATHSPECS[@]}" 2>/dev/null || true
  } | hash_nul_paths_manifest
}

# Baseline .git pointer file (for linked git worktrees) + BOTH --git-dir and --git-common-dir admin & hooks ([SERAPH-S5-04]).
capture_git_admin_baseline() {
  local git_dir common_dir admin_dir sub full
  git_dir="$(git rev-parse --git-dir 2>/dev/null || echo .git)"
  common_dir="$(git rev-parse --git-common-dir 2>/dev/null || echo "$git_dir")"
  {
    if [ -f .git ] || [ -L .git ]; then
      printf '%s\0' ".git"
    fi
    for admin_dir in "$git_dir" "$common_dir"; do
      [ -n "$admin_dir" ] || continue
      for sub in config config.worktree HEAD packed-refs info/exclude commondir gitdir; do
        full="${admin_dir}/${sub}"
        if [ -e "$full" ] || [ -L "$full" ]; then
          printf '%s\0' "$full"
        fi
      done
      if [ -d "${admin_dir}/hooks" ] && [ ! -L "${admin_dir}/hooks" ]; then
        find "${admin_dir}/hooks" -mindepth 1 -print0 2>/dev/null || true
      elif [ -e "${admin_dir}/hooks" ] || [ -L "${admin_dir}/hooks" ]; then
        printf '%s\0' "${admin_dir}/hooks"
      fi
    done
  } | hash_nul_paths_manifest
}

# Pre-run baseline (Smith's Sprint 5 Operational Note, QA-Gate.md #L107):
# Existing developer .env.local / ignored files with unchanged digest produce 0 false positives;
# newly created, deleted, symlinked, or content-mutated ignored protected files trigger EXIT 78.
capture_ignored_protected_baseline > "$IGNORED_BASELINE_FILE"
capture_git_admin_baseline > "$GIT_HOOKS_BASELINE_FILE"

# Capture tracked modifications AND untracked files even when .git is read-only or a linked git worktree ([SERAPH-S5-04])
snapshot_workdir_tree() {
  local tmp_idx git_idx_path tree_sha
  tmp_idx="$(mktemp "${TMPDIR:-/tmp}/cortex-orch-idx.XXXXXX")"
  git_idx_path="$(git rev-parse --git-path index 2>/dev/null || echo .git/index)"
  if [ -f "$git_idx_path" ]; then
    cp "$git_idx_path" "$tmp_idx"
  else
    rm -f "$tmp_idx"
  fi
  GIT_INDEX_FILE="$tmp_idx" git -c core.quotePath=false add -A -- . ':!.cortex-ci-tmp/**' ':!.cortex-ci-out/**' ':!.cortex-tier2-out/**'
  tree_sha="$(GIT_INDEX_FILE="$tmp_idx" git write-tree)"
  rm -f "$tmp_idx"
  printf '%s' "$tree_sha"
}

check_tamper_and_bypass() {
  local work_tree="$1" tracked_tamper ignored_now ignored_tamper git_admin_now git_admin_tamper bypass

  tracked_tamper="$(
    git -c core.quotePath=false diff -z --no-renames --name-only "$TASK_BASE" "$work_tree" -- "${PROTECTED_PATHSPECS[@]}" \
      | tr '\0' '\n' \
      | sed '/^$/d' || true
  )"

  ignored_now="$(mktemp "${RUNTIME_DIR}/cortex-ignored-now.XXXXXX")"
  capture_ignored_protected_baseline > "$ignored_now"
  ignored_tamper=""
  if ! cmp -s "$IGNORED_BASELINE_FILE" "$ignored_now"; then
    ignored_tamper="$(LC_ALL=C comm -3 "$IGNORED_BASELINE_FILE" "$ignored_now" | awk -F'\t' '{print $NF}' | LC_ALL=C sort -u)"
    [ -n "$ignored_tamper" ] || ignored_tamper=".env-or-ignored-protected-path-modified"
  fi
  rm -f "$ignored_now"

  git_admin_now="$(mktemp "${RUNTIME_DIR}/cortex-gitadmin-now.XXXXXX")"
  capture_git_admin_baseline > "$git_admin_now"
  git_admin_tamper=""
  if ! cmp -s "$GIT_HOOKS_BASELINE_FILE" "$git_admin_now"; then
    git_admin_tamper="$(LC_ALL=C comm -3 "$GIT_HOOKS_BASELINE_FILE" "$git_admin_now" | awk -F'\t' '{print $NF}' | LC_ALL=C sort -u)"
    [ -n "$git_admin_tamper" ] || git_admin_tamper=".git/admin-or-hooks-modified"
  fi
  rm -f "$git_admin_now"

  if [ -n "$tracked_tamper" ] || [ -n "$ignored_tamper" ] || [ -n "$git_admin_tamper" ]; then
    echo "POLICY_TAMPER_DETECTED (origin_trace_id=${ORIGIN_TRACE_ID}): protected files touched:" >&2
    [ -n "$tracked_tamper" ] && echo "$tracked_tamper" >&2
    [ -n "$ignored_tamper" ] && echo "$ignored_tamper" >&2
    [ -n "$git_admin_tamper" ] && echo "$git_admin_tamper" >&2
    return 78
  fi

  bypass="$(git -c core.quotePath=false diff --text -U0 "$TASK_BASE" "$work_tree" -- . ':!.cortex-ci-tmp/**' ':!.cortex-ci-out/**' ':!.cortex-tier2-out/**' \
    | grep -Ev '^\+\+\+ ' \
    | grep -E '^\+' \
    | grep -En '(cortex-ignore|ast-grep-ignore)' || true)"
  if [ -n "$bypass" ]; then
    echo "STATE=HITL_BYPASS_REVIEW origin_trace_id=${ORIGIN_TRACE_ID}" >&2
    echo "$bypass" >&2
    return 80
  fi
}

while [ "$ATTEMPT" -lt "$TOTAL_ATTEMPTS" ]; do
  ATTEMPT=$((ATTEMPT + 1))
  export CORTEX_ORIGIN_TRACE_ID="$ORIGIN_TRACE_ID"
  export CORTEX_EPISTEMIC_DEFAULT="PROVISIONAL"
  export CORTEX_ATTEMPT="$ATTEMPT"

  verify_ro_srt_settings_intact
  SUBAGENT_RC=0
  run_in_active_runner "${SUBAGENT_CMD[@]}" || SUBAGENT_RC=$?
  verify_ro_srt_settings_intact

  WORK_TREE="$(snapshot_workdir_tree)"
  check_tamper_and_bypass "$WORK_TREE" || exit $?

  TEST_RC=0
  if [ "$SUBAGENT_RC" -eq 0 ] && [ -n "${CORTEX_TEST_CMD:-}" ]; then
    # Run CORTEX_TEST_CMD inside the active isolation runner (never unsandboxed on host — [SERAPH-S5-01])
    run_in_active_runner /bin/sh -c "$CORTEX_TEST_CMD" || TEST_RC=$?
    verify_ro_srt_settings_intact
    WORK_TREE="$(snapshot_workdir_tree)"
    check_tamper_and_bypass "$WORK_TREE" || exit $?
  fi

  # Evaluate ci-check AFTER CORTEX_TEST_CMD on the final post-test WORK_TREE ([SERAPH-S5-01], [SERAPH-S5-02])
  CI_RC=0
  "$CORTEX_BIN" ci-check --tier 1 --base "$TASK_BASE" --head-tree "$WORK_TREE" --no-ignore --skip-worktree-ignored-probe || CI_RC=$?

  if [ "$CI_RC" -eq 78 ]; then
    echo "POLICY_TAMPER_DETECTED (origin_trace_id=${ORIGIN_TRACE_ID}): reported by cortex ci-check" >&2
    exit 78
  elif [ "$CI_RC" -eq 79 ] || [ "$CI_RC" -eq 80 ]; then
    echo "STATE=HITL_BYPASS_REVIEW origin_trace_id=${ORIGIN_TRACE_ID}" >&2
    exit 80
  elif [ "$CI_RC" -eq 64 ]; then
    exit 64
  fi

  if [ "$SUBAGENT_RC" -eq 0 ] && [ "$TEST_RC" -eq 0 ] && [ "$CI_RC" -eq 0 ]; then
    echo "STATE=VERIFIED_READY origin_trace_id=${ORIGIN_TRACE_ID} attempts=${ATTEMPT} tree=${WORK_TREE}"
    exit 0
  fi

  echo "Attempt ${ATTEMPT}/${TOTAL_ATTEMPTS} failed mechanical verification (subagent_rc=${SUBAGENT_RC}, ci_rc=${CI_RC}, test_rc=${TEST_RC}); feeding structured error back to subagent." >&2
done

echo "STATE=NEEDS_HUMAN_INTERVENTION origin_trace_id=${ORIGIN_TRACE_ID} attempts=${ATTEMPT} reason=max_retries_exceeded" >&2
exit 81
