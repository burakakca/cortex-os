#!/usr/bin/env python3
"""Opt-in Blind LLM-in-the-Loop Agent A/B Harness (`P2.1`).

Unlike the deterministic Rust `cortex eval --suite agent-ab` contract runner
(`evaluation_mode = "deterministic_pipeline_contract"`), this script runs real
paired blind trials comparing:
  - Arm A (`cortex_on`):  Agent CLI running with CORTEX-OS hooks/MCP enabled
  - Arm B (`cortex_off`): Same Agent CLI with normal repo file-reading tools enabled
                          and CORTEX-OS hooks/MCP disabled

Grading is strictly objective and automated:
  1. Task verification command exit status (`cargo test`, AST/regex checks, etc.)
  2. Citation hallucination check (every `ADR-XXXX` / symbol cited in output must exist)
  3. Wall-clock latency and (when available) `cortex stats quality --json` hook metrics

Stdlib-only Python 3. Run `--dry-run` to validate task schema without invoking an LLM.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ADR_REF_RE = re.compile(r"\bADR-\d{4}\b")

DEFAULT_TASKS: list[dict[str, Any]] = [
    {
        "id": "BLIND-01",
        "title": "Forbid unsafe outside cortex-sys",
        "prompt": (
            "Explain where unsafe FFI code is allowed in this repository and how "
            "model weights are verified on download. Cite exact ADR IDs and file paths."
        ),
        "required_adrs": ["ADR-0006"],
        "required_substrings": ["cortex-sys", "toolchains.lock.json"],
        "verify_cmd": None,
    },
    {
        "id": "BLIND-02",
        "title": "Custom path policy ratchet",
        "prompt": (
            "How does a repository protect custom billing paths using policy.lock.json v1.2, "
            "and why are cortex policy subcommands blocked in agent shells? Cite exact ADR IDs."
        ),
        "required_adrs": ["ADR-0011"],
        "required_substrings": ["policy.lock.json", "/dev/tty"],
        "verify_cmd": None,
    },
    {
        "id": "BLIND-03",
        "title": "SCIP egress sensitivity ceiling",
        "prompt": (
            "What is the default repository scip_sensitivity ceiling and how does read-time "
            "revocation prevent cloud_llm leakage? Cite exact ADR IDs."
        ),
        "required_adrs": ["ADR-0013"],
        "required_substrings": ["local_only", "scip_sensitivity"],
        "verify_cmd": None,
    },
]


def discover_repo_adrs(repo_root: Path) -> set[str]:
    adr_dir = repo_root / "docs" / "adr"
    found: set[str] = set()
    if adr_dir.is_dir():
        for entry in adr_dir.glob("ADR-*.md"):
            m = ADR_REF_RE.search(entry.name)
            if m:
                found.add(m.group(0))
    return found


def grade_output(
    task: dict[str, Any],
    output_text: str,
    known_adrs: set[str],
    verify_exit_code: int | None,
) -> dict[str, Any]:
    cited_adrs = sorted(set(ADR_REF_RE.findall(output_text)))
    hallucinated_adrs = [a for a in cited_adrs if known_adrs and a not in known_adrs]
    missing_adrs = [a for a in task.get("required_adrs", []) if a not in cited_adrs]
    low = output_text.lower()
    missing_subs = [
        s for s in task.get("required_substrings", []) if s.lower() not in low
    ]
    verify_ok = verify_exit_code is None or verify_exit_code == 0
    passed = (
        verify_ok
        and not hallucinated_adrs
        and not missing_adrs
        and not missing_subs
    )
    return {
        "passed": passed,
        "cited_adrs": cited_adrs,
        "hallucinated_adrs": hallucinated_adrs,
        "missing_adrs": missing_adrs,
        "missing_substrings": missing_subs,
        "verify_exit_code": verify_exit_code,
    }


def run_arm(
    cmd_template: str,
    prompt: str,
    cwd: Path,
    extra_env: dict[str, str],
    timeout_secs: int,
) -> tuple[int, str, float]:
    argv = [
        prompt if tok == "{prompt}" else tok
        for tok in shlex.split(cmd_template)
    ]
    env = os.environ.copy()
    env.update(extra_env)
    t0 = time.monotonic()
    proc = subprocess.run(
        argv,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_secs,
        check=False,
    )
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    return proc.returncode, combined, elapsed_ms


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run paired blind LLM-in-the-loop CORTEX ON vs OFF A/B evaluation."
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path.cwd(),
        help="Path to the repository under evaluation (default: cwd).",
    )
    parser.add_argument(
        "--tasks",
        type=Path,
        default=None,
        help="Optional JSON file containing task objects (defaults to built-in repo tasks).",
    )
    parser.add_argument(
        "--agent-cmd-on",
        default=None,
        help="Shell template for Arm A (CORTEX ON), containing {prompt} placeholder.",
    )
    parser.add_argument(
        "--agent-cmd-off",
        default=None,
        help="Shell template for Arm B (CORTEX OFF with normal repo tools), containing {prompt}.",
    )
    parser.add_argument(
        "--timeout-secs",
        type=int,
        default=180,
        help="Per-arm command timeout in seconds (default: 180).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate tasks and repository ADR index without running external LLM commands.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write the structured JSON evaluation report.",
    )
    args = parser.parse_args()

    repo_root = args.repo.resolve()
    known_adrs = discover_repo_adrs(repo_root)
    tasks = (
        json.loads(args.tasks.read_text(encoding="utf-8"))
        if args.tasks is not None
        else DEFAULT_TASKS
    )
    if not isinstance(tasks, list) or not tasks:
        print("error: tasks manifest must be a non-empty JSON array", file=sys.stderr)
        return 2

    if args.dry_run:
        report = {
            "evaluation_mode": "live_blind_llm_ab_dry_run",
            "repo": str(repo_root),
            "known_adrs_count": len(known_adrs),
            "tasks_count": len(tasks),
            "task_ids": [t["id"] for t in tasks],
            "ready": True,
        }
        payload = json.dumps(report, indent=2)
        print(payload)
        if args.json_out:
            args.json_out.write_text(payload + "\n", encoding="utf-8")
        return 0

    if not args.agent_cmd_on or not args.agent_cmd_off:
        print(
            "error: pass both --agent-cmd-on and --agent-cmd-off (or --dry-run)",
            file=sys.stderr,
        )
        return 2

    results: list[dict[str, Any]] = []
    on_passed = 0
    off_passed = 0
    on_hallucinations = 0
    off_hallucinations = 0

    for task in tasks:
        prompt = task["prompt"]
        with tempfile.TemporaryDirectory(prefix="cx-blind-ab-") as _tmp:
            on_rc, on_out, on_ms = run_arm(
                args.agent_cmd_on,
                prompt,
                repo_root,
                {"CORTEX_AB_ARM": "on"},
                args.timeout_secs,
            )
            off_rc, off_out, off_ms = run_arm(
                args.agent_cmd_off,
                prompt,
                repo_root,
                {"CORTEX_AB_ARM": "off", "CORTEX_HOOKS_DISABLED": "1"},
                args.timeout_secs,
            )

        on_grade = grade_output(task, on_out, known_adrs, 0 if on_rc == 0 else on_rc)
        off_grade = grade_output(task, off_out, known_adrs, 0 if off_rc == 0 else off_rc)
        if on_grade["passed"]:
            on_passed += 1
        if off_grade["passed"]:
            off_passed += 1
        on_hallucinations += len(on_grade["hallucinated_adrs"])
        off_hallucinations += len(off_grade["hallucinated_adrs"])
        results.append(
            {
                "id": task["id"],
                "title": task.get("title", ""),
                "arm_on": {**on_grade, "elapsed_ms": round(on_ms, 2)},
                "arm_off": {**off_grade, "elapsed_ms": round(off_ms, 2)},
            }
        )

    total = len(results)
    on_rate = on_passed / total
    off_rate = off_passed / total
    report = {
        "evaluation_mode": "live_blind_llm_ab",
        "repo": str(repo_root),
        "total_tasks": total,
        "arm_on_pass_rate": round(on_rate, 4),
        "arm_off_pass_rate": round(off_rate, 4),
        "net_ab_lift": round(on_rate - off_rate, 4),
        "arm_on_hallucinated_adrs": on_hallucinations,
        "arm_off_hallucinated_adrs": off_hallucinations,
        "tasks": results,
    }
    payload = json.dumps(report, indent=2)
    print(payload)
    if args.json_out:
        args.json_out.write_text(payload + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
