#!/usr/bin/env python3
"""D module hygiene gate for NetKraft (ticket 07e47731ca).

Rejects, in order:
  1. duplicate module names across the repository;
  2. mixed module roots: every product module under src/, tests/, and
     tools/ must use the single root `netkraft`; the host Lem parser
     tool under spec/ compiles as its own program and must use the root
     `spec` and no other root;
  3. module/path mismatches: the module name must equal the file path
     under its search root (dots match directory separators);
  4. duplicate protocol type definitions: each pinned shared protocol
     name must have exactly one definition in the whole tree.

Standalone app sources under tests/unikraft/ are exempt from rule 3.
The Unikraft app build compiles them by path with `ldc2 -c`; no module
imports them by name, so no search root exists to check them against.
They still must use the netkraft root.

Run from the repository root or anywhere: `python3 -B
tools/check_module_hygiene.py`. Exit 0 on success, 1 with one line per
violation.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

# Product trees share one module root.
PRODUCT_DIRS = ("src", "tests", "tools")
PRODUCT_ROOT = "netkraft"

# The host Lem parser tool is a separate program compiled with -I. .
# Its modules keep the `spec` root and stay path-honest from the repo root.
TOOL_DIR = "spec"
TOOL_ROOT = "spec"

SKIP_DIRS = {".git", ".fossil-settings", "build", "upstream"}

# Generated D snippets mixed in via string import; they carry no module
# declaration and are not part of any module tree.
MODULELESS = {"spec/ast/synth_data.d", "spec/ast/ipv6_synth_data.d"}

MODULE_RE = re.compile(r"^module\s+([\w.]+)\s*;", re.MULTILINE)

# Protocol vocabulary that must have exactly one source definition.
# Values are regexes matching the definition form at column 0.
PINNED_TYPES = {
    "TcpState": re.compile(r"^enum\s+TcpState[\s:]", re.MULTILINE),
    "RexmtMode": re.compile(r"^enum\s+RexmtMode[\s:]", re.MULTILINE),
    "TcpTimerKind": re.compile(r"^enum\s+TcpTimerKind[\s:]", re.MULTILINE),
    "Seq32": re.compile(r"^struct\s+Seq32\b", re.MULTILINE),
    "SeqLocal": re.compile(r"^alias\s+SeqLocal\s*=", re.MULTILINE),
    "SeqForeign": re.compile(r"^alias\s+SeqForeign\s*=", re.MULTILINE),
    "TcpCb": re.compile(r"^struct\s+TcpCb\b", re.MULTILINE),
    "SoftError": re.compile(r"^enum\s+SoftError[\s:]", re.MULTILINE),
}

MODULE_RE_DECL = re.compile(r"^(public\s+)?module\s")


def d_files(rel_dir: str) -> list[Path]:
    root = REPO / rel_dir
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        out.extend(
            Path(dirpath) / name for name in sorted(filenames) if name.endswith(".d")
        )
    return out


def module_of(path: Path) -> tuple[str, int] | None:
    """Return (module_name, line) of the single module declaration."""
    text = path.read_text(encoding="utf-8")
    matches = [
        (m.group(1), text[: m.start()].count("\n") + 1)
        for m in MODULE_RE.finditer(text)
        if MODULE_RE_DECL.match(m.group(0))
    ]
    if len(matches) != 1:
        return None
    return matches[0]


def main() -> int:
    errors: list[str] = []
    seen: dict[str, Path] = {}

    trees = [(rel, PRODUCT_ROOT) for rel in PRODUCT_DIRS]
    trees.append((TOOL_DIR, TOOL_ROOT))

    for rel_dir, expected_root in trees:
        for path in d_files(rel_dir):
            rel = path.relative_to(REPO)
            if rel.as_posix() in MODULELESS:
                continue
            found = module_of(path)
            if found is None:
                errors.append(f"{rel}: expected exactly one module declaration")
                continue
            module, line = found

            # Rule 1: no duplicates.
            if module in seen and seen[module] != path:
                errors.append(
                    f"{rel}: duplicate module name '{module}' "
                    f"(also in {seen[module].relative_to(REPO)})"
                )
            seen.setdefault(module, path)

            # Rule 2: one root per tree.
            root = module.split(".", 1)[0]
            if root != expected_root:
                errors.append(
                    f"{rel}: module '{module}' uses root '{root}', "
                    f"expected '{expected_root}'"
                )
                continue

            # Rule 3: path honesty (dots == directory separators).
            guest = rel.as_posix().startswith("tests/unikraft/")
            if guest and expected_root == PRODUCT_ROOT:
                continue  # standalone app source; compiled by path
            if expected_root == PRODUCT_ROOT:
                if rel_dir == "src":
                    base = REPO / "src"
                elif rel_dir == "tools":
                    base = REPO / "tools"
                else:
                    base = REPO / "tests"
                want = path.relative_to(base).with_suffix("").as_posix()
                # D package modules: package.d declares the parent name.
                if path.name == "package.d" and module.replace(".", "/") == str(
                    Path(want).parent
                ):
                    want = str(Path(want).parent)
            else:
                want = rel.with_suffix("").as_posix()
            if module.replace(".", "/") != want:
                errors.append(f"{rel}: module '{module}' does not match path '{want}'")

    # Rule 4: one definition per pinned protocol type. Column-0 matches
    # only, so indented uses and nested declarations never count.
    for name, pattern in PINNED_TYPES.items():
        hits: list[Path] = []
        for rel_dir, _root in trees:
            for path in d_files(rel_dir):
                text = path.read_text(encoding="utf-8")
                if pattern.search(text):
                    hits.append(path)
        if len(hits) != 1:
            where = ", ".join(str(p.relative_to(REPO)) for p in hits) or "nowhere"
            errors.append(
                f"protocol type '{name}' must be defined exactly once, "
                f"found {len(hits)}: {where}"
            )

    for err in errors:
        print(f"module-hygiene: {err}")
    if errors:
        return 1
    print(
        f"module-hygiene: ok ({len(seen)} modules, "
        f"roots {{{PRODUCT_ROOT}, {TOOL_ROOT}}}, "
        f"{len(PINNED_TYPES)} pinned types, one definition each)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
