#!/usr/bin/env python3
"""Fast zero-build 7-gate anti-drift SSOT verifier for CORTEX-OS."""
from __future__ import annotations

import json
import os
import pathlib
import re
import sys
import time
import tomllib
import unicodedata
import urllib.parse

VERSION_SSOT_ANCHOR = "2-two-axis-versioning-single-source-of-truth"
EXTERNAL_SCHEME_RE = re.compile(r"^(?:https?|mailto|tel|ftp|data|javascript):", re.I)
FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
FENCE_CLOSE_RE = re.compile(r"^\s*(`{3,}|~{3,})\s*$")
INLINE_CODE_RE = re.compile(r"(?<!\\)((?:\\\\)*)(?<!`)(`+)(?!`).+?(?<!`)\2(?!`)")
TOP_LEVEL_USER_GUIDES = (
    "how-it-works.md",
    "getting-started.md",
    "everyday-workflows.md",
    "ci-and-teams.md",
)
ALLOWED_TOP_LEVEL_DOCS = {"README.md", *TOP_LEVEL_USER_GUIDES}
BANNED_USER_DOC_CODE_RE = re.compile(
    r"\b(?:DF-[A-Za-z0-9-]+|TM-\d+|DOC-\d+|CXSNAP\d+|CXEMB\d+|EP-\d+|AC-\d+|MF-V\d+-\d+|EXO-V\d+-\d+|P[12]-[A-Z0-9]+|GAP-\d+|DC-\d+|H(?:[3-9]|1\d)|StatelessZeroDb|SqliteOnlyZeroModel|LazyStatefulAllowed|CommandInitPolicy|O_NOFOLLOW)\b"
    r"|(?:`|\(|\[|,\s*)(?:C[1-9]|M[5-9])(?=`|\)|\]|,)"
)
BANNED_USER_DOC_RS_RE = re.compile(r"\b[a-z0-9_]+\.rs\b")
RUST_LIT_PATTERN = r'(?<![A-Za-z0-9_])(?:br|cr|r)(#*)"|"(?:\\.|[^"\\])*"|\'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^\'\\])\''
RUST_LIT_RE = re.compile(RUST_LIT_PATTERN, re.S)
RUST_TOK_RE = re.compile(rf"//[^\n]*|/\*|{RUST_LIT_PATTERN}", re.S)
CFG_OR_LIT_RE = re.compile(rf"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]|{RUST_LIT_PATTERN}", re.S)


def rel_str(root: pathlib.Path, path: pathlib.Path | str) -> str:
    if isinstance(path, str):
        return path
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def load_ssot(root: pathlib.Path) -> tuple[str, tuple[int, ...], str, int, str]:
    def req(rel: str) -> str:
        p = root / rel
        if not p.is_file():
            sys.exit(f"{rel}:1: [SSOT] missing required SSOT file")
        return p.read_text(encoding="utf-8")

    ws_ver = tomllib.loads(req("Cargo.toml")).get("workspace", {}).get("package", {}).get("version")
    if not isinstance(ws_ver, str) or not re.fullmatch(r"\d+\.\d+\.\d+", ws_ver):
        sys.exit(f"Cargo.toml:1: [SSOT] invalid or missing [workspace.package].version ({ws_ver!r})")
    schema_rs = req("crates/cortex-core/src/schema.rs")
    m_schema = re.search(r'pub\s+const\s+CORTEX_SCHEMA_VERSION\s*:\s*&str\s*=\s*"([^"]+)"', schema_rs)
    if not m_schema or not re.fullmatch(r"\d+\.\d+\.\d+", m_schema.group(1)):
        sys.exit("crates/cortex-core/src/schema.rs:1: [SSOT] missing or invalid CORTEX_SCHEMA_VERSION")
    m_user = re.search(r"pub\s+const\s+CORTEX_SCHEMA_USER_VERSION\s*:\s*[iu]\d+\s*=\s*(\d+)\s*;", schema_rs)
    if not m_user or int(m_user.group(1)) < 5:
        sys.exit("crates/cortex-core/src/schema.rs:1: [SSOT] missing or invalid CORTEX_SCHEMA_USER_VERSION")
    lock_rs = req("crates/cortex-core/src/policy_ratchet/lockfile.rs")
    m_policy = re.search(r'pub\s+const\s+POLICY_LOCK_SCHEMA_VERSION\s*:\s*&str\s*=\s*"([^"]+)"', lock_rs)
    if not m_policy or not re.fullmatch(r"\d+\.\d+", m_policy.group(1)):
        sys.exit("crates/cortex-core/src/policy_ratchet/lockfile.rs:1: [SSOT] missing or invalid POLICY_LOCK_SCHEMA_VERSION")
    return ws_ver, tuple(int(p) for p in ws_ver.split(".")), m_schema.group(1), int(m_user.group(1)), m_policy.group(1)


def parse_sealed_adrs(root: pathlib.Path) -> list[tuple[str, str, pathlib.Path]]:
    adr_dir = root / "docs" / "adr"
    sealed: list[tuple[str, str, pathlib.Path]] = []
    for p in sorted(adr_dir.glob("ADR-*.md")) if adr_dir.is_dir() else []:
        lines = p.read_text(encoding="utf-8").splitlines()
        if not lines or lines[0].strip() != "---":
            continue
        epistemic = uid = None
        for line in lines[1:]:
            s = line.strip()
            if s == "---":
                break
            if m := re.match(r'^epistemic_status\s*:\s*["\']?([A-Za-z0-9_-]+)["\']?$', s):
                epistemic = m.group(1)
            elif m := re.match(r'^uid\s*:\s*["\']?([A-Za-z0-9_-]+)["\']?$', s):
                uid = m.group(1)
        if epistemic == "HUMAN_VERIFIED":
            sealed.append((uid or p.stem, p.name, p.resolve()))
    return sealed


def _rust_lit_end(src: str, i: int) -> int:
    m = RUST_LIT_RE.match(src, i)
    if not m:
        return i
    if m.group(1) is not None:
        tok = '"' + "#" * len(m.group(1))
        pos = src.find(tok, m.end())
        return (pos + len(tok)) if pos != -1 else len(src)
    return m.end()


def _scan_balanced(src: str, i: int, open_ch: str, close_ch: str) -> int:
    """Starting just after `open_ch`, return index just after its matching `close_ch`."""
    depth, n = 1, len(src)
    while i < n and depth > 0:
        if (lit := _rust_lit_end(src, i)) > i:
            i = lit
            continue
        depth += (src[i] == open_ch) - (src[i] == close_ch)
        i += 1
    return i


def strip_rust_comments_and_cfg_tests(src: str) -> str:
    """Strip Rust //, nested /* */ comments, and #[cfg(test)] items, preserving line numbers."""
    out: list[str] = []
    pos, n = 0, len(src)
    while pos < n and (m := RUST_TOK_RE.search(src, pos)):
        out.append(src[pos : m.start()])
        tok = m.group(0)
        if tok.startswith("//"):
            pos = m.end()
        elif tok == "/*":
            depth, j = 1, m.end()
            while j < n and depth > 0:
                if src[j : j + 2] == "/*":
                    depth, j = depth + 1, j + 2
                elif src[j : j + 2] == "*/":
                    depth, j = depth - 1, j + 2
                else:
                    if src[j] == "\n":
                        out.append("\n")
                    j += 1
            pos = j
        else:
            pos = _rust_lit_end(src, m.start())
            out.append(src[m.start() : pos])
    out.append(src[pos:])

    clean, res, pos = "".join(out), [], 0
    n = len(clean)
    while pos < n and (m := CFG_OR_LIT_RE.search(clean, pos)):
        res.append(clean[pos : m.start()])
        if clean[m.start()] == "#":
            i, brack = m.end(), 0
            while i < n:
                if (lit := _rust_lit_end(clean, i)) > i:
                    i = lit
                    continue
                if clean[i] == "[":
                    brack += 1
                elif clean[i] == "]":
                    brack = max(0, brack - 1)
                elif clean[i] == "{":
                    i = _scan_balanced(clean, i + 1, "{", "}")
                    break
                elif clean[i] == ";" and brack == 0:
                    i += 1
                    break
                i += 1
            res.append("\n" * clean[m.start() : i].count("\n"))
            pos = i
        else:
            pos = _rust_lit_end(clean, m.start())
            res.append(clean[m.start() : pos])
    res.append(clean[pos:])
    return "".join(res)


def parse_cli_commands(root: pathlib.Path, cli_path: pathlib.Path) -> list[tuple[str, str, int]]:
    cleaned = strip_rust_comments_and_cfg_tests(cli_path.read_text(encoding="utf-8"))
    m_enum = re.search(r"\bpub\s+enum\s+Commands\s*\{", cleaned)
    if not m_enum:
        sys.exit(f"{rel_str(root, cli_path)}:1: [SSOT] missing `pub enum Commands`")
    body_start = m_enum.end()
    body = cleaned[body_start : _scan_balanced(cleaned, body_start, "{", "}") - 1]
    segments: list[tuple[int, str]] = []
    seg_start = j = dp = db = dc = 0
    while j < len(body):
        if (lit := _rust_lit_end(body, j)) > j:
            j = lit
            continue
        c = body[j]
        dp += (c == "(") - (c == ")")
        db += (c == "[") - (c == "]")
        dc += (c == "{") - (c == "}")
        if c == "," and dp == db == dc == 0:
            if body[seg_start:j].strip():
                segments.append((body_start + seg_start, body[seg_start:j]))
            seg_start = j + 1
        j += 1
    if body[seg_start:].strip():
        segments.append((body_start + seg_start, body[seg_start:]))

    commands: list[tuple[str, str, int]] = []
    for abs_off, seg in segments:
        pos, override = 0, None
        while pos < len(seg):
            while pos < len(seg) and seg[pos].isspace():
                pos += 1
            if seg[pos : pos + 2] != "#[":
                break
            end = _scan_balanced(seg, pos + 2, "[", "]")
            attr = seg[pos:end]
            if re.match(r"^#\[\s*command\s*\(", attr) and (mn := re.search(r'\bname\s*=\s*"([^"]+)"', attr)):
                override = mn.group(1)
            pos = end
        if m_id := re.match(r"([A-Za-z_][A-Za-z0-9_]*)", seg[pos:]):
            ident = m_id.group(1)
            kebab = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1-\2", re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", ident)).lower()
            commands.append((ident, override or kebab, cleaned.count("\n", 0, abs_off + pos) + 1))
    return commands


def _is_escaped(text: str, idx: int) -> bool:
    bs, k = 0, idx - 1
    while k >= 0 and text[k] == "\\":
        bs, k = bs + 1, k - 1
    return (bs % 2) == 1


def iter_non_fenced_lines(md_path: pathlib.Path) -> list[tuple[int, str]]:
    rows: list[tuple[int, str]] = []
    in_fence, fence_ch, fence_len = False, "", 0
    for line_no, line in enumerate(md_path.read_text(encoding="utf-8").splitlines(), 1):
        if not in_fence:
            if (m := FENCE_OPEN_RE.match(line)) and (m.group(1)[0] == "~" or "`" not in m.group(2)):
                in_fence, fence_ch, fence_len = True, m.group(1)[0], len(m.group(1))
                continue
            rows.append((line_no, line))
        elif (m := FENCE_CLOSE_RE.match(line)) and m.group(1)[0] == fence_ch and len(m.group(1)) >= fence_len:
            in_fence = False
    return rows


def extract_links_from_line(line: str) -> list[str]:
    cleaned = INLINE_CODE_RE.sub(lambda m: m.group(1) + " ", line)
    targets: list[str] = []
    i, n = 0, len(cleaned)
    while i < n - 1:
        if cleaned[i] == "]" and cleaned[i + 1] == "(" and not _is_escaped(cleaned, i):
            brack, b = 1, i - 1
            while b >= 0 and brack > 0:
                if not _is_escaped(cleaned, b):
                    brack += (cleaned[b] == "]") - (cleaned[b] == "[")
                b -= 1
            if brack != 0:
                i += 2
                continue
            j = i + 2
            while j < n and cleaned[j] in " \t":
                j += 1
            if j >= n:
                break
            if cleaned[j] == "<":
                end_gt = j + 1
                while end_gt < n and (cleaned[end_gt] != ">" or _is_escaped(cleaned, end_gt)):
                    end_gt += 1
                if end_gt >= n:
                    i += 2
                    continue
                tgt, k = cleaned[j + 1 : end_gt].strip(), end_gt + 1
            else:
                start, pd = j, 0
                while j < n and not (cleaned[j] in " \t" and pd == 0):
                    if cleaned[j] == "(" and not _is_escaped(cleaned, j):
                        pd += 1
                    elif cleaned[j] == ")" and not _is_escaped(cleaned, j):
                        if pd == 0:
                            break
                        pd -= 1
                    j += 1
                tgt, k = cleaned[start:j].strip(), j
            in_q, td = None, 0
            while k < n and not (cleaned[k] == ")" and in_q is None and td == 0 and not _is_escaped(cleaned, k)):
                c = cleaned[k]
                if in_q:
                    in_q = None if (c == in_q and not _is_escaped(cleaned, k)) else in_q
                elif c in ('"', "'") and not _is_escaped(cleaned, k):
                    in_q = c
                elif c in "()" and not _is_escaped(cleaned, k):
                    td += (c == "(") - (c == ")")
                k += 1
            if k < n and cleaned[k] == ")" and tgt:
                targets.append(tgt)
                i = k + 1
                continue
        i += 1
    return targets


def github_slug(raw_heading: str) -> str:
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)|<[^>]+>", lambda m: m.group(1) or "", raw_heading)
    text = re.sub(r"(`+)(.*?)\1", r"\2", text)
    text = re.sub(r"\*\*|~~|(?<!\\)\*", "", text)
    text = re.sub(r"(?<!\w)__([^_]+)__(?!\w)|(?<!\w)_([^_]+)_(?!\w)", lambda m: m.group(1) or m.group(2), text)
    text = re.sub(r"\\([\\`*_{}\[\]()#+\-.!])", r"\1", text).lower()
    return "".join(ch for ch in text if ch in (" ", "-", "_") or unicodedata.category(ch)[0] in ("L", "N", "M")).replace(" ", "-")


def collect_anchors(md_path: pathlib.Path, cache: dict[pathlib.Path, set[str]]) -> set[str]:
    resolved = md_path.resolve()
    if resolved in cache:
        return cache[resolved]
    counts: dict[str, int] = {}
    anchors: set[str] = set()
    for _, line in iter_non_fenced_lines(resolved):
        for hm in re.finditer(r'<(?:a|div|span|h[1-6])\b[^>]*\b(?:id|name)=["\']([^"\']+)["\']', line, re.I):
            anchors.add(hm.group(1).strip().lower())
        if mh := re.match(r"^\s{0,3}#{1,6}[ \t]+(.+?)\s*$", line):
            if base := github_slug(re.sub(r"[ \t]+#+[ \t]*$", "", mh.group(1)).strip()):
                counts[base] = 0 if base not in counts else counts[base] + 1
                slug = base if counts[base] == 0 else f"{base}-{counts[base]}"
                while slug in anchors:
                    counts[base] += 1
                    slug = f"{base}-{counts[base]}"
                anchors.add(slug)
    cache[resolved] = anchors
    return anchors


def resolve_link(root: pathlib.Path, doc_path: pathlib.Path, raw_target: str) -> tuple[pathlib.Path, str | None]:
    path_part, anchor = raw_target.split("#", 1) if "#" in raw_target else (raw_target, None)
    path_part = urllib.parse.unquote(path_part.split("?", 1)[0])
    if path_part == "":
        return doc_path.resolve(), anchor
    return ((root / path_part.lstrip("/")) if path_part.startswith("/") else (doc_path.parent / path_part)).resolve(), anchor


def main() -> int:
    t0 = time.monotonic()
    cwd = pathlib.Path.cwd()
    root = cwd if (cwd / "Cargo.toml").is_file() else pathlib.Path(__file__).resolve().parent.parent
    violations: list[str] = []

    def fail(path: pathlib.Path | str, line: int, gate: str, msg: str) -> None:
        violations.append(f"{rel_str(root, path)}:{line}: [{gate}] {msg}")

    def read_json(path: pathlib.Path, gate: str) -> tuple[str, dict[str, object]] | None:
        text = path.read_text(encoding="utf-8")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            fail(path, exc.lineno, gate, f"invalid JSON: {exc.msg}")
            return None
        return text, data if isinstance(data, dict) else {}

    ws_ver, ws_tuple, schema_ver, user_ver, policy_ver = load_ssot(root)
    sealed_adrs = parse_sealed_adrs(root)
    if not sealed_adrs:
        fail("docs/adr", 1, "SSOT", "no HUMAN_VERIFIED docs/adr/ADR-*.md files found")
    cli_path = root / "crates" / "cortex-cli" / "src" / "cli.rs"
    cli_commands = parse_cli_commands(root, cli_path)
    if not cli_commands:
        fail(cli_path, 1, "SSOT", "no Commands variants parsed from crates/cortex-cli/src/cli.rs")

    top_docs = sorted((root / "docs").glob("*.md")) if (root / "docs").is_dir() else []
    internal_docs = (
        sorted((root / "docs" / "internals").glob("*.md"))
        if (root / "docs" / "internals").is_dir()
        else []
    )
    discovered_docs = [*top_docs, *internal_docs]
    versioning_doc = root / "docs" / "internals" / "versioning-and-release-architecture.md"
    ssot_banner_docs = (versioning_doc,)
    pointer_docs = list(dict.fromkeys(
        p for p in (root / "CONTRIBUTING.md", root / "docs" / "README.md", *discovered_docs)
        if p.resolve() != versioning_doc.resolve()
    ))

    # G1-BANNER: Strict single-file version SSOT + anti-sprawl pointer invariant
    canonical_banner = (
        f'- **Product / Schema Version:** `v{ws_ver}` (`CORTEX_SCHEMA_VERSION = "{schema_ver}"`, '
        f'`user_version = {user_ver}`, `policy.lock.json` `schema_version = "{policy_ver}"`)'
    )
    banner_re = re.compile(r"\*\*Product\s*/\s*(?:Schema|Binary)\s+Version:?\*\*")
    for doc in ssot_banner_docs:
        if not doc.is_file():
            fail(doc, 1, "G1-BANNER", "missing required version-SSOT document")
            continue
        top = doc.read_text(encoding="utf-8").splitlines()[:25]
        hits = [i for i, l in enumerate(top, 1) if banner_re.search(l)]
        if len(hits) != 1 or top[hits[0] - 1].strip() != canonical_banner:
            fail(doc, hits[0] if hits else 1, "G1-BANNER", f"expected single exact canonical banner in lines 1-25: {canonical_banner}")
        for idx, line in enumerate(top, 1):
            if re.search(r"\bin\s+preparation\b", line, re.I):
                fail(doc, idx, "G1-BANNER", "stale 'in preparation' version banner phrase in lines 1-25")

    versioning_res = versioning_doc.resolve()
    root_readme_doc = root / "README.md"
    if not root_readme_doc.is_file():
        fail(root_readme_doc, 1, "G1-BANNER", "missing root README.md")
    else:
        readme_lines = root_readme_doc.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(readme_lines[:25], 1):
            if re.search(r"\bin\s+preparation\b", line, re.I):
                fail(root_readme_doc, idx, "G1-BANNER", "stale 'in preparation' version banner phrase in lines 1-25")
        has_versioning_link = False
        for line_no, line in iter_non_fenced_lines(root_readme_doc):
            cleaned_line = INLINE_CODE_RE.sub(lambda m: m.group(1) + " ", line)
            if banner_re.search(cleaned_line):
                fail(root_readme_doc, line_no, "G1-BANNER", "version sprawl forbidden: only docs/internals/versioning-and-release-architecture.md may carry '**Product / Schema Version:**'")
            for tgt in extract_links_from_line(line):
                if not EXTERNAL_SCHEME_RE.match(tgt) and resolve_link(root, root_readme_doc, tgt)[0] == versioning_res:
                    has_versioning_link = True
        if not has_versioning_link:
            fail(root_readme_doc, 1, "G1-BANNER", "README.md must link to docs/internals/versioning-and-release-architecture.md")

    for doc in pointer_docs:
        if not doc.is_file():
            fail(doc, 1, "G1-BANNER", "missing required living documentation file")
            continue
        top, has_ptr, ptr_line = doc.read_text(encoding="utf-8").splitlines()[:25], False, 1
        for line_no, line in iter_non_fenced_lines(doc):
            cleaned_line = INLINE_CODE_RE.sub(lambda m: m.group(1) + " ", line)
            if banner_re.search(cleaned_line):
                fail(doc, line_no, "G1-BANNER", "version sprawl forbidden: only docs/internals/versioning-and-release-architecture.md may carry '**Product / Schema Version:**'")
        for idx, line in enumerate(top, 1):
            if re.search(r"\bin\s+preparation\b", line, re.I):
                fail(doc, idx, "G1-BANNER", "stale 'in preparation' version banner phrase in lines 1-25")
            if re.match(r"^\s*-\s+\*\*Version\s*&\s*Schema\s+SSOT:\*\*", line):
                ptr_line = idx
                for tgt in extract_links_from_line(line):
                    if not EXTERNAL_SCHEME_RE.match(tgt):
                        tp, ta = resolve_link(root, doc, tgt)
                        if tp == versioning_res and (ta or "").lower() == VERSION_SSOT_ANCHOR:
                            has_ptr = True
        if not has_ptr:
            fail(doc, ptr_line, "G1-BANNER", f"missing '- **Version & Schema SSOT:**' pointing to versioning-and-release-architecture.md#{VERSION_SSOT_ANCHOR} in lines 1-25")

    # G2-LINKS: Relative file links & GitHub-slugified #anchors
    link_scan_docs = list(dict.fromkeys((root / "README.md", root / "CONTRIBUTING.md", root / "SECURITY.md", *discovered_docs)))
    anchor_cache: dict[pathlib.Path, set[str]] = {}
    link_targets: dict[pathlib.Path, set[pathlib.Path]] = {}
    checked_links = 0
    for doc in link_scan_docs:
        if not doc.is_file():
            fail(doc, 1, "G2-LINKS", "missing required documentation file")
            continue
        seen: set[pathlib.Path] = set()
        for line_no, line in iter_non_fenced_lines(doc):
            for raw in extract_links_from_line(line):
                if EXTERNAL_SCHEME_RE.match(raw):
                    continue
                checked_links += 1
                target_path, anchor = resolve_link(root, doc, raw)
                if not target_path.exists():
                    fail(doc, line_no, "G2-LINKS", f"broken relative link '{raw}'")
                    continue
                seen.add(target_path)
                if anchor:
                    afile = (target_path / "README.md") if target_path.is_dir() else target_path
                    decoded = urllib.parse.unquote(anchor)
                    if not afile.is_file():
                        fail(doc, line_no, "G2-LINKS", f"broken anchor '#{anchor}' on directory link '{raw}' (no README.md)")
                    elif afile.suffix.lower() in {".md", ".markdown"}:
                        if decoded.lower() not in collect_anchors(afile, anchor_cache):
                            fail(doc, line_no, "G2-LINKS", f"broken heading anchor '#{anchor}' in '{raw}'")
                    elif not re.fullmatch(r"L\d+(?:-L?\d+)?", decoded):
                        fail(doc, line_no, "G2-LINKS", f"unsupported non-markdown fragment '#{anchor}' in '{raw}'")
        link_targets[doc.resolve()] = seen

    # G3-CHANGELOG: Top SemVer, Unreleased hygiene, live schema intro
    cl_path = root / "CHANGELOG.md"
    if not cl_path.is_file():
        fail(cl_path, 1, "G3-CHANGELOG", "CHANGELOG.md is missing")
    else:
        cl_lines, top_rel = cl_path.read_text(encoding="utf-8").splitlines(), None
        for idx, line in enumerate(cl_lines, 1):
            if top_rel is None and (m := re.match(r"^## \[(\d+\.\d+\.\d+)\]", line)):
                top_rel = (idx, m.group(1))
            if re.match(r"^## \[Unreleased\]", line, re.I):
                for v in re.findall(r"\bv?(\d+\.\d+\.\d+)\b", line):
                    if tuple(int(x) for x in v.split(".")) <= ws_tuple:
                        fail(cl_path, idx, "G3-CHANGELOG", f"stale Unreleased heading targets v{v} <= v{ws_ver}")
        if top_rel is None:
            fail(cl_path, 1, "G3-CHANGELOG", "missing numbered SemVer release heading '## [X.Y.Z]'")
        elif top_rel[1] != ws_ver:
            fail(cl_path, top_rel[0], "G3-CHANGELOG", f"top release '## [{top_rel[1]}]' != Cargo.toml '{ws_ver}'")
        cl_intro = "\n".join(cl_lines[:25])
        if schema_ver not in cl_intro:
            fail(cl_path, 1, "G3-CHANGELOG", f"top 25 lines missing live CORTEX_SCHEMA_VERSION '{schema_ver}'")
        if not re.search(rf"(?:\buser_version\s*=\s*{user_ver}\b|\bMigration\s+v{user_ver}\b)", cl_intro):
            fail(cl_path, 1, "G3-CHANGELOG", f"top 25 lines missing 'user_version = {user_ver}' or 'Migration v{user_ver}'")

    # G4-CLI: Every `pub enum Commands` variant documented in docs/internals/features-and-cli-guide.md
    cli_guide = root / "docs" / "internals" / "features-and-cli-guide.md"
    if not cli_guide.is_file():
        fail(cli_guide, 1, "G4-CLI", "docs/internals/features-and-cli-guide.md is missing")
    else:
        guide_text = cli_guide.read_text(encoding="utf-8")
        for ident, cmd, cli_line in cli_commands:
            if not re.search(rf"(?:\bcortex\s+{re.escape(cmd)}(?![A-Za-z0-9_-])|`{re.escape(cmd)}(?:`|\s))", guide_text):
                fail(cli_guide, 1, "G4-CLI", f"missing CLI subcommand '{cmd}' (crates/cortex-cli/src/cli.rs:{cli_line} Commands::{ident})")

    # G5-ADRS: Sole ADR registry parity in docs/README.md + README.md link
    docs_readme, root_readme = root / "docs" / "README.md", root / "README.md"
    if not docs_readme.is_file():
        fail(docs_readme, 1, "G5-ADRS", "missing sole ADR registry docs/README.md")
    else:
        for uid, fname, adr_res in sealed_adrs:
            if adr_res not in link_targets.get(docs_readme.resolve(), set()):
                fail(docs_readme, 1, "G5-ADRS", f"sealed HUMAN_VERIFIED ADR {uid} ({fname}) is not linked in docs/README.md")
    if not root_readme.is_file():
        fail(root_readme, 1, "G5-ADRS", "missing root README.md")
    elif docs_readme.resolve() not in link_targets.get(root_readme.resolve(), set()):
        fail(root_readme, 1, "G5-ADRS", "README.md must link to sole ADR registry docs/README.md")

    # G6-MANIFESTS: Dockerfile.ci, plugin.json, managed.lock.json, mise.toml:1
    df_path = root / "Dockerfile.ci"
    if not df_path.is_file():
        fail(df_path, 1, "G6-MANIFESTS", "Dockerfile.ci is missing")
    else:
        df_text, arg_count = df_path.read_text(encoding="utf-8"), 0
        for idx, line in enumerate(df_text.splitlines(), 1):
            if m := re.match(r"^\s*ARG\s+CORTEX_VERSION\s*=\s*([^\s#]+)", line):
                arg_count += 1
                if (val := m.group(1).strip("\"'")) != ws_ver:
                    fail(df_path, idx, "G6-MANIFESTS", f"ARG CORTEX_VERSION={val} != Cargo.toml {ws_ver}")
            if (m := re.match(r"^#\s+CORTEX-OS\s+v(\d+\.\d+\.\d+)\b", line)) and m.group(1) != ws_ver:
                fail(df_path, idx, "G6-MANIFESTS", f"stale header v{m.group(1)} != v{ws_ver}")
            if (m := re.match(r'^#\s+export\s+VERSION="v(\d+\.\d+\.\d+)"', line)) and m.group(1) != ws_ver:
                fail(df_path, idx, "G6-MANIFESTS", f'stale example VERSION="v{m.group(1)}" != "v{ws_ver}"')
        if arg_count == 0:
            fail(df_path, 1, "G6-MANIFESTS", f"missing 'ARG CORTEX_VERSION={ws_ver}'")
        required_copy_assets = (
            "toolchains.lock.json",
            "profiles/scip-macos-seatbelt.sb",
            "scripts/cortex-scip-linux-sandbox.sh",
            "profiles/.srt-settings.json",
            ".container-use/environment.json",
            ".github/workflows/cortex-ci.yml",
        )
        for asset in required_copy_assets:
            if not re.search(rf"^\s*COPY\s+.*(?<!\S){re.escape(asset)}(?!\S)", df_text, re.M):
                fail(df_path, 1, "G6-MANIFESTS", f"missing 'COPY' line for include_str! asset '{asset}'")
        di_path = root / ".dockerignore"
        if di_path.is_file() and not di_path.is_symlink():
            di_text = di_path.read_text(encoding="utf-8")
            for asset in required_copy_assets:
                if not re.search(rf"^!{re.escape(asset)}\s*$", di_text, re.M):
                    fail(di_path, 1, "G6-MANIFESTS", f"missing '!{asset}' allowlist line for include_str! asset")

    plugin_path = root / ".agents" / "plugins" / "cortex-os" / "plugin.json"
    if not plugin_path.is_file():
        fail(plugin_path, 1, "G6-MANIFESTS", "plugin.json is missing")
    elif parsed := read_json(plugin_path, "G6-MANIFESTS"):
        p_text, p_data = parsed
        if (p_ver := p_data.get("version")) != ws_ver:
            vl = next((i for i, l in enumerate(p_text.splitlines(), 1) if re.search(r'"version"\s*:', l)), 1)
            fail(plugin_path, vl, "G6-MANIFESTS", f'plugin.json "version" ({p_ver!r}) != Cargo.toml ({ws_ver!r})')

    managed_path = root / ".cortex" / "managed.lock.json"
    if managed_path.is_symlink():
        fail(managed_path, 1, "G6-MANIFESTS", "refusing symlinked .cortex/managed.lock.json")
    elif managed_path.is_file() and (parsed := read_json(managed_path, "G6-MANIFESTS")):
        m_text, m_data = parsed
        m_lines = m_text.splitlines()
        if (lock_ver := m_data.get("cortex_version")) != ws_ver:
            vl = next((i for i, l in enumerate(m_lines, 1) if '"cortex_version"' in l), 1)
            fail(
                managed_path,
                vl,
                "G6-MANIFESTS",
                f'cortex_version ({lock_ver!r}) != {ws_ver!r}; run `cortex upgrade --restart-service` in /dev/tty',
            )
        entries = m_data.get("entries")
        if not isinstance(entries, dict) or not entries:
            fail(managed_path, 1, "G6-MANIFESTS", "missing or empty 'entries' map in .cortex/managed.lock.json")
        else:
            for key, entry in sorted(entries.items()):
                m_ver = entry.get("managed_version") if isinstance(entry, dict) else None
                if m_ver != ws_ver:
                    el = next((i for i, l in enumerate(m_lines, 1) if f'"{key}"' in l), 1)
                    fail(
                        managed_path,
                        el,
                        "G6-MANIFESTS",
                        f'entries["{key}"].managed_version ({m_ver!r}) != {ws_ver!r}; run `cortex upgrade --restart-service` (or `--resolve {key}`) in /dev/tty',
                    )

    merge_sidecars: list[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in (".git", "target", "node_modules"))
        for fname in sorted(filenames):
            if fname.endswith(".cortex-merge"):
                merge_sidecars.append(pathlib.Path(dirpath) / fname)
    for sidecar in merge_sidecars:
        fail(
            sidecar,
            1,
            "G6-MANIFESTS",
            "unresolved '*.cortex-merge' sidecar exists in repository; reconcile via `cortex upgrade --resolve <path>` in /dev/tty",
        )

    mise_path = root / "mise.toml"
    if mise_path.is_file():
        mise_text = mise_path.read_text(encoding="utf-8")
        line1 = (mise_text.splitlines() or [""])[0]
        for ver_found in re.findall(r"\bv?(\d+\.\d+\.\d+)\b", line1):
            if ver_found != ws_ver:
                fail(mise_path, 1, "G6-MANIFESTS", f"mise.toml:1 hardcodes outdated version '{ver_found}' (workspace is '{ws_ver}')")

    rt_path = root / "rust-toolchain.toml"
    if rt_path.is_file():
        rt_channel = tomllib.loads(rt_path.read_text(encoding="utf-8")).get("toolchain", {}).get("channel")
        if isinstance(rt_channel, str) and re.fullmatch(r"\d+\.\d+\.\d+", rt_channel):
            if mise_path.is_file():
                mise_rust = tomllib.loads(mise_path.read_text(encoding="utf-8")).get("tools", {}).get("rust")
                if mise_rust != rt_channel:
                    fail(mise_path, 1, "G6-MANIFESTS", f"mise.toml tools.rust ({mise_rust!r}) != rust-toolchain.toml ({rt_channel!r})")
            if df_path.is_file():
                for idx, line in enumerate(df_path.read_text(encoding="utf-8").splitlines(), 1):
                    if m := re.match(r"^\s*FROM\s+rust:(\d+\.\d+\.\d+)-", line):
                        if m.group(1) != rt_channel:
                            fail(df_path, idx, "G6-MANIFESTS", f"Dockerfile.ci rust:{m.group(1)} != rust-toolchain.toml ({rt_channel})")
            for wf_rel in (".github/workflows/rust-ci.yml", ".github/workflows/release.yml"):
                wf_path = root / wf_rel
                if wf_path.is_file():
                    for idx, line in enumerate(wf_path.read_text(encoding="utf-8").splitlines(), 1):
                        if m := re.match(r'^\s*(RUST_TOOLCHAIN|RUSTUP_TOOLCHAIN)\s*:\s*["\']?(\d+\.\d+\.\d+)["\']?\s*$', line):
                            if m.group(2) != rt_channel:
                                fail(wf_path, idx, "G6-MANIFESTS", f"{m.group(1)}={m.group(2)} != rust-toolchain.toml ({rt_channel})")

    # G7-USER-DOC-HYGIENE: Keep top-level docs/ to README.md + 4 crisp user guides and keep
    # user-facing guides free of internal tracking codes and Rust source file paths.
    actual_top_docs = {p.name for p in top_docs}
    for extra in sorted(actual_top_docs - ALLOWED_TOP_LEVEL_DOCS):
        fail(
            root / "docs" / extra,
            1,
            "G7-USER-DOC-HYGIENE",
            f"unexpected top-level doc 'docs/{extra}'; move internal specs into docs/internals/",
        )
    for req_guide in TOP_LEVEL_USER_GUIDES:
        guide_path = root / "docs" / req_guide
        if not guide_path.is_file():
            fail(guide_path, 1, "G7-USER-DOC-HYGIENE", f"missing required top-level user guide 'docs/{req_guide}'")
            continue
        for line_no, line in enumerate(guide_path.read_text(encoding="utf-8").splitlines(), 1):
            if m := BANNED_USER_DOC_CODE_RE.search(line):
                fail(guide_path, line_no, "G7-USER-DOC-HYGIENE", f"banned internal tracking token '{m.group(0)}' in user-facing guide")
        for line_no, line in iter_non_fenced_lines(guide_path):
            if m := BANNED_USER_DOC_RS_RE.search(line):
                fail(guide_path, line_no, "G7-USER-DOC-HYGIENE", f"internal Rust source filename '{m.group(0)}' in user-facing prose")
    if root_readme_doc.is_file():
        for line_no, line in iter_non_fenced_lines(root_readme_doc):
            if m := BANNED_USER_DOC_CODE_RE.search(line):
                fail(root_readme_doc, line_no, "G7-USER-DOC-HYGIENE", f"banned internal tracking token '{m.group(0)}' in README.md")
            if m := BANNED_USER_DOC_RS_RE.search(line):
                fail(root_readme_doc, line_no, "G7-USER-DOC-HYGIENE", f"internal Rust source filename '{m.group(0)}' in README.md prose")

    elapsed = time.monotonic() - t0
    if violations:
        print(f"docs-ssot-check: FAILED ({len(violations)} violation(s) in {elapsed:.3f}s)", file=sys.stderr)
        for v in violations:
            print(f"  {v}", file=sys.stderr)
        return 1
    print(f"docs-ssot-check: OK (7/7 gates passed in {elapsed:.3f}s)")
    print(f"  SSOT version     : v{ws_ver} | schema={schema_ver} (user_version={user_ver}) | policy.lock={policy_ver}")
    print(f"  Living docs      : {len(ssot_banner_docs)} version-SSOT + README.md + {len(pointer_docs)} pointer docs verified (G1)")
    print(f"  Links & anchors  : {checked_links} relative links verified across {len(link_scan_docs)} docs (G2)")
    print(f"  CLI subcommands  : {len(cli_commands)} Commands variants verified in docs/internals/features-and-cli-guide.md (G4)")
    print(f"  Sealed ADRs      : {len(sealed_adrs)} HUMAN_VERIFIED ADRs in sole registry docs/README.md + README link (G5)")
    print("  Manifests        : Dockerfile.ci, plugin.json, managed.lock.json, mise.toml coherent (G6)")
    print(f"  User-doc hygiene : README.md + {len(TOP_LEVEL_USER_GUIDES)} top-level user guides clean (G7)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
