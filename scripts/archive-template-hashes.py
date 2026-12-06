#!/usr/bin/env python3
"""Deterministically extract and archive canonical managed template SHA-256 hashes (with profile tags)
for the current workspace version (or an explicit Git ref) into
`crates/cortex-cli/assets/historical_template_hashes.json`.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

ASSET_REL = "crates/cortex-cli/assets/historical_template_hashes.json"
EMITTER_TEST = "upgrade::catalog::tests::emit_current_version_template_hashes_json"
BEGIN_MARKER = "CORTEX_TEMPLATE_HASHES_JSON_BEGIN"
END_MARKER = "CORTEX_TEMPLATE_HASHES_JSON_END"
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_PROFILE_TAGS = frozenset(
    {
        "lean",
        "socratic",
        "oss",
        "default",
        "lean+oss",
        "lean+default",
        "socratic+oss",
        "socratic+default",
    }
)


def parse_semver(ver: str) -> tuple[int, int, int] | None:
    m = SEMVER_RE.fullmatch(ver)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def validate_rel_path(rel: object) -> bool:
    if not isinstance(rel, str) or not rel:
        return False
    if rel.startswith("/") or "\\" in rel or '"' in rel:
        return False
    if any(ord(c) < 0x20 or ord(c) >= 0x7F for c in rel):
        return False
    parts = rel.split("/")
    return all(p not in ("", ".", "..") for p in parts)


def atomic_write_text(path: pathlib.Path, content: str) -> None:
    if path.is_symlink():
        raise RuntimeError(f"Refusing to overwrite symlink {path}")
    tmp_path = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        with tmp_path.open("w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def run_git_capture(root: pathlib.Path, args: list[str]) -> str | None:
    proc = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)
    if proc.returncode != 0:
        return None
    out = proc.stdout.strip()
    return out or None


def normalize_emitted_rows(raw_rows: object) -> list[dict[str, str]]:
    if not isinstance(raw_rows, list) or not raw_rows:
        raise RuntimeError("Emitter returned empty or non-list 'rows'")
    seen: set[tuple[str, str]] = set()
    rows: list[dict[str, str]] = []
    for idx, item in enumerate(raw_rows):
        if not isinstance(item, dict):
            raise RuntimeError(f"Emitter row[{idx}] is not a JSON object")
        rel = item.get("path")
        digest = item.get("sha256")
        profile = item.get("profile")
        if not validate_rel_path(rel):
            raise RuntimeError(f"Emitter row[{idx}] invalid relative path: {rel!r}")
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            raise RuntimeError(f"Emitter row[{idx}] ({rel}) invalid sha256: {digest!r}")
        if profile is not None:
            if not isinstance(profile, str) or profile not in ALLOWED_PROFILE_TAGS:
                raise RuntimeError(f"Emitter row[{idx}] ({rel}) invalid profile tag: {profile!r}")
        pair = (rel, digest)
        if pair in seen:
            raise RuntimeError(f"Emitter returned duplicate ({rel}, {digest}) row")
        seen.add(pair)
        row: dict[str, str] = {"path": rel, "sha256": digest}
        if profile is not None:
            row["profile"] = profile
        rows.append(row)
    rows.sort(key=lambda r: (r["path"], r["sha256"]))
    return rows


def extract_rows_from_cargo(
    build_cwd: pathlib.Path, target_dir: pathlib.Path
) -> tuple[str, list[dict[str, str]]]:
    env = os.environ.copy()
    env["CORTEX_DISABLE_LOCAL_METRICS"] = "1"
    env.setdefault("CARGO_TARGET_DIR", str(target_dir))
    cmd = [
        "cargo",
        "test",
        "-p",
        "cortex-cli",
        "--lib",
        "--locked",
        "--",
        "--ignored",
        "--exact",
        "--nocapture",
        EMITTER_TEST,
    ]
    proc = subprocess.run(cmd, cwd=build_cwd, env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise RuntimeError(f"Template hash emitter failed with exit code {proc.returncode}")

    lines = proc.stdout.splitlines()
    try:
        start_idx = lines.index(BEGIN_MARKER)
        end_idx = lines.index(END_MARKER, start_idx + 1)
    except ValueError as exc:
        sys.stderr.write(proc.stdout)
        raise RuntimeError(
            f"Emitter output missing {BEGIN_MARKER}..{END_MARKER} markers "
            "(ensure target ref includes emit_current_version_template_hashes_json)"
        ) from exc

    payload_text = "\n".join(lines[start_idx + 1 : end_idx]).strip()
    payload = json.loads(payload_text)
    if not isinstance(payload, dict):
        raise RuntimeError("Emitter payload must be a JSON object")
    ver = payload.get("version")
    if not isinstance(ver, str) or parse_semver(ver) is None:
        raise RuntimeError(f"Emitter returned invalid SemVer version: {ver!r}")
    rows = normalize_emitted_rows(payload.get("rows"))
    return ver, rows


def extract_rows(
    root: pathlib.Path, git_ref: str | None
) -> tuple[str, list[dict[str, str]]]:
    target_dir = root / "target"
    if not git_ref:
        return extract_rows_from_cargo(root, target_dir)

    ref_sha = run_git_capture(root, ["rev-parse", "--verify", f"{git_ref}^{{commit}}"])
    if not ref_sha:
        raise RuntimeError(f"Unknown Git ref: {git_ref!r}")
    head_sha = run_git_capture(root, ["rev-parse", "HEAD"])
    dirty_code = run_git_capture(
        root, ["status", "--porcelain", "--", "crates/", "Cargo.toml", "Cargo.lock"]
    )
    if ref_sha == head_sha and not dirty_code:
        return extract_rows_from_cargo(root, target_dir)

    tmp_base = target_dir / "tmp"
    tmp_base.mkdir(parents=True, exist_ok=True)
    wt_dir = pathlib.Path(tempfile.mkdtemp(prefix="archive-hashes-wt-", dir=tmp_base))
    try:
        # Remove empty dir before `git worktree add` creates it cleanly.
        wt_dir.rmdir()
        subprocess.run(
            ["git", "worktree", "add", "--detach", str(wt_dir), ref_sha],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        )
        return extract_rows_from_cargo(wt_dir, target_dir)
    finally:
        subprocess.run(
            ["git", "worktree", "remove", "--force", str(wt_dir)],
            cwd=root,
            capture_output=True,
            text=True,
        )
        if wt_dir.exists():
            shutil.rmtree(wt_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Archive canonical managed template SHA-256 hashes into historical_template_hashes.json."
    )
    parser.add_argument(
        "--version",
        dest="expected_version",
        help="Assert the extracted version matches this strict SemVer (e.g. 3.16.0).",
    )
    parser.add_argument(
        "--git-ref",
        dest="git_ref",
        help="Extract templates from a clean detached worktree at this Git ref (e.g. v3.16.0).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify the archived entry matches extracted canonical hashes without modifying files.",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting an already-tagged historical release version if hashes differ.",
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help="Skip running scripts/check-historical-hashes.py after updating.",
    )
    args = parser.parse_args(argv)

    if args.expected_version is not None and parse_semver(args.expected_version) is None:
        print(f"ERROR: invalid SemVer for --version: {args.expected_version!r}", file=sys.stderr)
        return 1

    cwd = pathlib.Path.cwd()
    root = cwd if (cwd / "Cargo.toml").is_file() else pathlib.Path(__file__).resolve().parent.parent
    asset_path = root / ASSET_REL
    if asset_path.is_symlink() or not asset_path.is_file():
        print(f"ERROR: missing or symlinked {ASSET_REL}", file=sys.stderr)
        return 1

    try:
        catalog = json.loads(asset_path.read_text(encoding="utf-8"))
        if not isinstance(catalog, dict) or catalog.get("schema_version") != 1:
            raise RuntimeError(f"{ASSET_REL}: expected schema_version == 1 JSON object")
        versions = catalog.get("versions")
        if not isinstance(versions, dict):
            raise RuntimeError(f"{ASSET_REL}: missing 'versions' object")

        emitted_ver, canonical_rows = extract_rows(root, args.git_ref)
        if args.expected_version and emitted_ver != args.expected_version:
            raise RuntimeError(
                f"Extracted version ({emitted_ver}) != requested --version ({args.expected_version})"
            )
        if not args.git_ref:
            ws_ver = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))[
                "workspace"
            ]["package"]["version"]
            if emitted_ver != ws_ver:
                raise RuntimeError(
                    f"Extracted binary CARGO_PKG_VERSION ({emitted_ver}) != Cargo.toml ({ws_ver})"
                )

        existing = versions.get(emitted_ver)
        tagged_count = sum(1 for r in canonical_rows if "profile" in r)

        if args.check:
            if existing == canonical_rows:
                print(
                    f"archive-template-hashes: OK ({emitted_ver} verified: "
                    f"{len(canonical_rows)} rows [{tagged_count} profile-tagged])"
                )
                return 0
            if existing is None:
                print(
                    f"archive-template-hashes: FAILED ({emitted_ver} missing from {ASSET_REL})",
                    file=sys.stderr,
                )
            else:
                print(
                    f"archive-template-hashes: FAILED ({emitted_ver} drifted in {ASSET_REL}; "
                    f"archived={len(existing)} rows vs canonical={len(canonical_rows)} rows)",
                    file=sys.stderr,
                )
            return 1

        if existing == canonical_rows:
            print(
                f"archive-template-hashes: OK ({emitted_ver} already archived and up to date: "
                f"{len(canonical_rows)} rows [{tagged_count} profile-tagged])"
            )
            return 0

        if existing is not None:
            tag_exists = (
                run_git_capture(root, ["rev-parse", "-q", "--verify", f"refs/tags/v{emitted_ver}"])
                is not None
            )
            if tag_exists and not args.overwrite:
                raise RuntimeError(
                    f"Refusing to mutate already-tagged release {emitted_ver} in {ASSET_REL} "
                    "(pass --overwrite only if intentionally backfilling metadata)"
                )

        updated_versions = dict(versions)
        updated_versions[emitted_ver] = canonical_rows
        sorted_versions = {
            k: updated_versions[k]
            for k in sorted(
                updated_versions.keys(),
                key=lambda v: parse_semver(v) or (0, 0, 0),
            )
        }
        updated_catalog = {
            "schema_version": 1,
            "versions": sorted_versions,
        }
        atomic_write_text(asset_path, json.dumps(updated_catalog, indent=2) + "\n")

        if not args.no_verify:
            verify = subprocess.run(
                [sys.executable, str(root / "scripts" / "check-historical-hashes.py")],
                cwd=root,
                capture_output=True,
                text=True,
            )
            if verify.returncode != 0:
                sys.stderr.write(verify.stdout)
                sys.stderr.write(verify.stderr)
                raise RuntimeError("check-historical-hashes.py failed after archiving")

        action = "updated" if existing is not None else "archived"
        print(
            f"archive-template-hashes: OK ({action} {emitted_ver}: "
            f"{len(canonical_rows)} rows [{tagged_count} profile-tagged], "
            f"total {len(sorted_versions)} versions)"
        )
        return 0
    except Exception as exc:
        print(f"archive-template-hashes: ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
