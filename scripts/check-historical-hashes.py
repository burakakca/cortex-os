#!/usr/bin/env python3
"""Verify determinism, digest hygiene, and release coverage of historical_template_hashes.json."""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tomllib

ASSET_REL = "crates/cortex-cli/assets/historical_template_hashes.json"
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PROFILE_TAG_MIN_SEMVER = (3, 12, 0)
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
REQUIRED_BASELINE_VERSIONS = (
    "3.5.0",
    "3.6.0",
    "3.7.0",
    "3.7.1",
    "3.8.0",
    "3.8.1",
    "3.9.0",
    "3.9.1",
    "3.10.0",
    "3.10.1",
    "3.11.0",
    "3.11.2",
    "3.12.0",
    "3.13.0",
)
REQUIRED_CORE_PATHS = (
    ".agents/plugins/cortex-os/hooks.json",
    ".agents/plugins/cortex-os/mcp_config.json",
    ".agents/plugins/cortex-os/plugin.json",
    ".agents/plugins/cortex-os/rules/AGENTS.md",
    ".container-use/environment.json",
    ".github/workflows/cortex-ci.yml",
    "profiles/.srt-settings.json",
    "profiles/scip-macos-seatbelt.sb",
    "scripts/cortex-scip-linux-sandbox.sh",
)


def parse_semver(ver: str) -> tuple[int, int, int] | None:
    m = SEMVER_RE.fullmatch(ver)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def load_json_no_dups(path: pathlib.Path, errors: list[str]) -> tuple[str, object | None]:
    raw = path.read_text(encoding="utf-8")

    def hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                errors.append(f"{ASSET_REL}: duplicate JSON object key {k!r}")
            out[k] = v
        return out

    try:
        return raw, json.loads(raw, object_pairs_hook=hook)
    except json.JSONDecodeError as exc:
        errors.append(f"{ASSET_REL}:{exc.lineno}: invalid JSON: {exc.msg}")
        return raw, None


def validate_rel_path(rel: object) -> bool:
    """Validate clean ASCII relative path compatible with zero-copy #[serde(borrow)] &str."""
    if not isinstance(rel, str) or not rel:
        return False
    if rel.startswith("/") or "\\" in rel or '"' in rel:
        return False
    if any(ord(c) < 0x20 or ord(c) >= 0x7F for c in rel):
        return False
    parts = rel.split("/")
    return all(p not in ("", ".", "..") for p in parts)


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_git_capture(root: pathlib.Path, args: list[str]) -> str | None:
    try:
        proc = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    out = proc.stdout.strip()
    return out or None


def check_managed_lock_coverage(
    root: pathlib.Path,
    label: str,
    lock_data: dict[str, object],
    all_hashes_by_path: dict[str, set[str]],
    allow_live_disk_match: bool,
    errors: list[str],
) -> int:
    entries = lock_data.get("entries")
    if not isinstance(entries, dict):
        errors.append(f"{label}: missing or non-object 'entries'")
        return 0
    checked = 0
    for rel, entry in sorted(entries.items()):
        if not isinstance(entry, dict) or entry.get("mode") != "FullTemplate":
            continue
        checked += 1
        tpl_hash = entry.get("template_hash")
        if not isinstance(tpl_hash, str) or not SHA256_RE.fullmatch(tpl_hash):
            errors.append(f"{label}: invalid template_hash for {rel!r}: {tpl_hash!r}")
            continue
        known = all_hashes_by_path.get(rel, set())
        if not known:
            errors.append(f"{ASSET_REL}: no historical entries recorded for managed path {rel!r} (from {label})")
            continue
        if tpl_hash in known:
            continue
        if allow_live_disk_match:
            disk_path = root / rel
            if disk_path.is_file() and not disk_path.is_symlink() and sha256_file(disk_path) == tpl_hash:
                continue
        errors.append(
            f"{ASSET_REL}: missing historical template_hash {tpl_hash} for {rel!r} "
            f"(managed_version={entry.get('managed_version')!r} in {label})"
        )
    return checked


def verify_tag_lockfile(
    root: pathlib.Path,
    tag_name: str,
    all_hashes_by_path: dict[str, set[str]],
    allow_live_disk_match: bool,
    errors: list[str],
) -> int:
    raw = run_git_capture(root, ["show", f"{tag_name}:.cortex/managed.lock.json"])
    if not raw:
        return 0
    try:
        tag_lock = json.loads(raw)
    except json.JSONDecodeError as exc:
        errors.append(f"{tag_name}:.cortex/managed.lock.json: invalid JSON: {exc.msg}")
        return 0
    if not isinstance(tag_lock, dict):
        return 0
    return check_managed_lock_coverage(
        root,
        f"{tag_name}:.cortex/managed.lock.json",
        tag_lock,
        all_hashes_by_path,
        allow_live_disk_match=allow_live_disk_match,
        errors=errors,
    )


def main() -> int:
    cwd = pathlib.Path.cwd()
    root = cwd if (cwd / "Cargo.toml").is_file() else pathlib.Path(__file__).resolve().parent.parent
    asset_path = root / ASSET_REL
    errors: list[str] = []

    if asset_path.is_symlink() or not asset_path.is_file():
        print(f"ERROR: missing or symlinked {ASSET_REL}", file=sys.stderr)
        return 1

    raw_text, parsed = load_json_no_dups(asset_path, errors)
    if not isinstance(parsed, dict):
        for err in errors:
            print(f"  {err}", file=sys.stderr)
        return 1

    if list(parsed.keys()) != ["schema_version", "versions"]:
        errors.append(f"{ASSET_REL}: top-level keys must be ['schema_version', 'versions'], got {list(parsed.keys())}")
    schema_ver = parsed.get("schema_version")
    if type(schema_ver) is not int or schema_ver != 1:
        errors.append(f"{ASSET_REL}: schema_version must be integer 1, got {schema_ver!r}")

    versions = parsed.get("versions")
    if not isinstance(versions, dict) or not versions:
        errors.append(f"{ASSET_REL}: 'versions' must be a non-empty JSON object")
        for err in errors:
            print(f"  {err}", file=sys.stderr)
        return 1

    version_keys = list(versions.keys())
    parsed_semvers: list[tuple[int, int, int]] = []
    for v in version_keys:
        sv = parse_semver(v)
        if sv is None:
            errors.append(f"{ASSET_REL}: invalid strict SemVer version key {v!r}")
        else:
            parsed_semvers.append(sv)
    if len(parsed_semvers) == len(version_keys) and not all(
        a < b for a, b in zip(parsed_semvers, parsed_semvers[1:])
    ):
        errors.append(f"{ASSET_REL}: version keys must be strictly ascending by SemVer")

    for req_ver in REQUIRED_BASELINE_VERSIONS:
        if req_ver not in versions:
            errors.append(f"{ASSET_REL}: missing required baseline release version {req_ver!r}")

    all_hashes_by_path: dict[str, set[str]] = {}
    profile_by_pair: dict[tuple[str, str], str] = {}
    total_rows = 0
    for ver, rows in versions.items():
        if not isinstance(rows, list) or not rows:
            errors.append(f"{ASSET_REL}: version {ver!r} must map to a non-empty array")
            continue
        ver_sv = parse_semver(ver)
        seen_rows: set[tuple[str, str]] = set()
        row_keys: list[tuple[str, str]] = []
        rows_by_path: dict[str, list[tuple[str, str | None]]] = {}
        for idx, row in enumerate(rows):
            if not isinstance(row, dict) or list(row.keys()) not in (
                ["path", "sha256"],
                ["path", "sha256", "profile"],
            ):
                errors.append(
                    f"{ASSET_REL}: {ver}[{idx}] must have exact keys ['path', 'sha256'] or ['path', 'sha256', 'profile']"
                )
                continue
            rel = row["path"]
            digest = row["sha256"]
            profile = row.get("profile")
            if not validate_rel_path(rel):
                errors.append(f"{ASSET_REL}: {ver}[{idx}] invalid relative ASCII path {rel!r}")
                continue
            if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
                errors.append(f"{ASSET_REL}: {ver}[{idx}] ({rel}) sha256 must match ^[0-9a-f]{{64}}$")
                continue
            if profile is not None:
                if not isinstance(profile, str) or profile not in ALLOWED_PROFILE_TAGS:
                    errors.append(
                        f"{ASSET_REL}: {ver}[{idx}] ({rel}) invalid profile tag {profile!r}"
                    )
                    continue
            pair = (rel, digest)
            if pair in seen_rows:
                errors.append(f"{ASSET_REL}: duplicate ({ver}, {rel}, {digest}) row")
                continue
            if profile is not None:
                prev_profile = profile_by_pair.get(pair)
                if prev_profile is not None and prev_profile != profile:
                    errors.append(
                        f"{ASSET_REL}: conflicting profile tags for ({rel}, {digest}): "
                        f"{prev_profile!r} vs {profile!r} in {ver}"
                    )
                else:
                    profile_by_pair[pair] = profile
            seen_rows.add(pair)
            row_keys.append(pair)
            rows_by_path.setdefault(rel, []).append((digest, profile))
            all_hashes_by_path.setdefault(rel, set()).add(digest)
            total_rows += 1
        if row_keys != sorted(row_keys):
            errors.append(f"{ASSET_REL}: entries under version {ver!r} are not sorted by (path, sha256)")
        if ver_sv is not None and ver_sv >= PROFILE_TAG_MIN_SEMVER:
            for rel, items in sorted(rows_by_path.items()):
                if len(items) <= 1:
                    continue
                seen_profiles: set[str] = set()
                for digest, profile in items:
                    if profile is None:
                        errors.append(
                            f"{ASSET_REL}: {ver} multi-variant path {rel!r} ({digest}) missing 'profile' tag"
                        )
                    elif profile in seen_profiles:
                        errors.append(
                            f"{ASSET_REL}: {ver} duplicate profile tag {profile!r} for {rel!r}"
                        )
                    else:
                        seen_profiles.add(profile)

    canonical_text = json.dumps(parsed, indent=2) + "\n"
    if raw_text != canonical_text:
        errors.append(f"{ASSET_REL}: file formatting is not canonical json.dumps(indent=2) + trailing newline")

    ws_ver = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    ws_sv = parse_semver(ws_ver)
    latest_catalog_ver = version_keys[-1]
    latest_catalog_paths = {
        row["path"]
        for row in versions.get(latest_catalog_ver, [])
        if isinstance(row, dict) and isinstance(row.get("path"), str)
    }
    for core_path in REQUIRED_CORE_PATHS:
        if core_path not in latest_catalog_paths:
            errors.append(
                f"{ASSET_REL}: latest version {latest_catalog_ver!r} missing core canonical template path {core_path!r}"
            )

    # Verify latest stable release tag coverage without deadlocking right after tagging a brand-new ws_ver.
    tag_checked = 0
    latest_tag = run_git_capture(root, ["describe", "--tags", "--abbrev=0", "--match", "v[0-9]*"])
    if latest_tag:
        tag_ver = latest_tag.removeprefix("v")
        tag_sv = parse_semver(tag_ver)
        if tag_sv is not None:
            if ws_sv is not None and tag_sv < ws_sv:
                # Previous release tag MUST already be archived in historical_template_hashes.json.
                if tag_ver not in versions:
                    errors.append(
                        f"{ASSET_REL}: previous release tag {latest_tag} ({tag_ver}) must be archived before releasing v{ws_ver}"
                    )
                tag_checked = verify_tag_lockfile(
                    root, latest_tag, all_hashes_by_path, allow_live_disk_match=False, errors=errors
                )
            elif tag_ver in versions:
                tag_checked = verify_tag_lockfile(
                    root, latest_tag, all_hashes_by_path, allow_live_disk_match=False, errors=errors
                )
            else:
                # Immediately after tagging ws_ver (before next dev cycle archives it), enforce the
                # prior stable tag strictly and verify the current tag against historical or live disk.
                prev_tag = run_git_capture(
                    root, ["describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", f"{latest_tag}^"]
                )
                if prev_tag:
                    prev_ver = prev_tag.removeprefix("v")
                    if parse_semver(prev_ver) is not None and prev_ver not in versions:
                        errors.append(
                            f"{ASSET_REL}: prior release tag {prev_tag} ({prev_ver}) is missing from versions"
                        )
                    tag_checked += verify_tag_lockfile(
                        root, prev_tag, all_hashes_by_path, allow_live_disk_match=False, errors=errors
                    )
                tag_checked += verify_tag_lockfile(
                    root, latest_tag, all_hashes_by_path, allow_live_disk_match=True, errors=errors
                )

    ws_checked = 0
    managed_lock = root / ".cortex" / "managed.lock.json"
    if managed_lock.is_symlink():
        errors.append(".cortex/managed.lock.json: refusing symlink")
    elif managed_lock.is_file():
        try:
            lock_data = json.loads(managed_lock.read_text(encoding="utf-8"))
            if isinstance(lock_data, dict):
                ws_checked = check_managed_lock_coverage(
                    root,
                    ".cortex/managed.lock.json",
                    lock_data,
                    all_hashes_by_path,
                    allow_live_disk_match=True,
                    errors=errors,
                )
        except json.JSONDecodeError as exc:
            errors.append(f".cortex/managed.lock.json:{exc.lineno}: invalid JSON: {exc.msg}")

    if errors:
        print(f"check-historical-hashes: FAILED ({len(errors)} error(s))", file=sys.stderr)
        for err in errors:
            print(f"  ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"check-historical-hashes: OK ({len(versions)} versions [{version_keys[0]}..{latest_catalog_ver}], "
        f"{total_rows} unique rows, workspace={ws_ver}, tag={latest_tag or 'none'} "
        f"({tag_checked} tag + {ws_checked} workspace managed templates verified))"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
