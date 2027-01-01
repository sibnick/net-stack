#!/usr/bin/env python3
"""Unified E2E test orchestrator for NetKraft (ticket 276a884731).

Runs selected suites from tests/conformance/, tests/unikraft/, and
tools/nktest/. Merges results into summary.json, junit.xml, and
summary.md, with optional archival to fossil uv.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
VALID_TIERS = ("fast", "full", "release")
_SKIP_LINE_RE = re.compile(r"^SKIP\s+\S+:\s*(.+)$", re.MULTILINE)
_RULE_TARGET_RE = re.compile(r"^([A-Za-z0-9_.\-][A-Za-z0-9_.\- ]*?)\s*:(?!=)")
_FAIL_LINE_RE = re.compile(r"^(FAIL\s|ERROR\s|AssertionError:|TimeoutError:)")
_BOILERPLATE_RE = re.compile(
    r"^(make(\[\d+\])?:\s+(Leaving directory|Entering directory|\*\*\*)|[{}])$"
)


@dataclass(frozen=True)
class SuiteSpec:
    name: str
    category: str  # "unit" | "conformance" | "qemu" | "nktest" | "fuzz"
    tiers: tuple[str, ...]
    make_target: str = ""
    probe_mode: str = ""  # "" | "tapnet" | "qemu_tap"
    timeout_s: int = 300


@dataclass
class SuiteResult:
    name: str
    category: str
    status: str  # "PASS" | "FAIL" | "SKIP" | "TIMEOUT" | "ERROR"
    duration_s: float
    exit_code: int
    command: list[str]
    log_file: str
    detail: str = ""
    subchecks: list[dict[str, Any]] = field(default_factory=list)


SUITES: tuple[SuiteSpec, ...] = (
    # Tier fast (also included in full and release).
    SuiteSpec(
        name="nktest-unit",
        category="unit",
        tiers=("fast", "full", "release"),
        timeout_s=120,
    ),
    SuiteSpec(
        name="qemu-gate",
        category="qemu",
        tiers=("fast", "full", "release"),
        make_target="test-qemu",
        timeout_s=300,
    ),
    SuiteSpec(
        name="qemu-ipv6",
        category="qemu",
        tiers=("fast", "full", "release"),
        make_target="test-qemu-ipv6",
        timeout_s=300,
    ),
    SuiteSpec(
        name="qemu-posix",
        category="qemu",
        tiers=("fast", "full", "release"),
        make_target="test-qemu-posix",
        timeout_s=300,
    ),
    SuiteSpec(
        name="tapnet",
        category="conformance",
        tiers=("fast", "full", "release"),
        make_target="test-tapnet",
        probe_mode="tapnet",
        timeout_s=180,
    ),
    SuiteSpec(
        name="scapy",
        category="conformance",
        tiers=("fast", "full", "release"),
        make_target="test-scapy",
        probe_mode="tapnet",
        timeout_s=300,
    ),
    SuiteSpec(
        name="packetdrill",
        category="conformance",
        tiers=("fast", "full", "release"),
        make_target="test-packetdrill",
        probe_mode="tapnet",
        timeout_s=300,
    ),
    SuiteSpec(
        name="nktest-micro-httpd",
        category="nktest",
        tiers=("fast", "full", "release"),
        timeout_s=300,
    ),
    # Tier full (also included in release).
    SuiteSpec(
        name="tcpreq",
        category="conformance",
        tiers=("full", "release"),
        make_target="test-tcpreq",
        probe_mode="tapnet",
        timeout_s=1800,
    ),
    SuiteSpec(
        name="scapy-v6",
        category="conformance",
        tiers=("full", "release"),
        make_target="test-scapy-v6",
        probe_mode="tapnet",
        timeout_s=300,
    ),
    SuiteSpec(
        name="packetdrill-v6",
        category="conformance",
        tiers=("full", "release"),
        make_target="test-packetdrill-v6",
        probe_mode="tapnet",
        timeout_s=300,
    ),
    SuiteSpec(
        name="nginx-testnginx",
        category="conformance",
        tiers=("full", "release"),
        make_target="test-nginx-suite",
        probe_mode="nginx",
        timeout_s=2700,
    ),
    SuiteSpec(
        name="curl-sw",
        category="conformance",
        tiers=("full", "release"),
        make_target="test-curl-suite",
        probe_mode="curl",
        timeout_s=3600,
    ),
    SuiteSpec(
        name="transport",
        category="conformance",
        tiers=("full", "release"),
        make_target="test-transport",
        probe_mode="tapnet",
        timeout_s=600,
    ),
    SuiteSpec(
        name="qemu-smp",
        category="qemu",
        tiers=("full", "release"),
        make_target="test-qemu-smp",
        timeout_s=300,
    ),
    SuiteSpec(
        name="qemu-mq",
        category="qemu",
        tiers=("full", "release"),
        make_target="test-qemu-mq",
        probe_mode="qemu_tap",
        timeout_s=600,
    ),
    SuiteSpec(
        name="qemu-ddos",
        category="qemu",
        tiers=("full", "release"),
        make_target="test-qemu-ddos",
        timeout_s=300,
    ),
    SuiteSpec(
        name="qemu-offload",
        category="qemu",
        tiers=("full", "release"),
        make_target="test-qemu-offload",
        timeout_s=600,
    ),
    SuiteSpec(
        name="qemu-ffm",
        category="qemu",
        tiers=("full", "release"),
        make_target="test-qemu-ffm",
        timeout_s=600,
    ),
    SuiteSpec(
        name="fuzz-asan",
        category="fuzz",
        tiers=("full", "release"),
        make_target="test-fuzz-asan",
        probe_mode="tapnet",
        timeout_s=480,
    ),
    # Tier release.
    SuiteSpec(
        name="qemu-tap",
        category="qemu",
        tiers=("release",),
        make_target="test-qemu-tap",
        probe_mode="qemu_tap",
        timeout_s=1200,
    ),
)

_SUITE_BY_NAME: dict[str, SuiteSpec] = {s.name: s for s in SUITES}


def parse_make_targets(makefile_path: Path) -> set[str]:
    """Extract target names from .PHONY declarations and rule headers."""
    targets: set[str] = set()
    if not makefile_path.is_file():
        return targets

    raw_lines = makefile_path.read_text(encoding="utf-8", errors="replace").splitlines()
    joined: list[str] = []
    buf = ""
    for line in raw_lines:
        if line.endswith("\\"):
            buf += line[:-1] + " "
        else:
            joined.append(buf + line)
            buf = ""
    if buf:
        joined.append(buf)

    for line in joined:
        if not line or line[0] in ("\t", " ", "#"):
            continue
        if line.startswith(".PHONY:"):
            for tok in line[len(".PHONY:") :].split():
                if tok and not tok.startswith("$"):
                    targets.add(tok)
            continue
        match = _RULE_TARGET_RE.match(line)
        if match:
            for tok in match.group(1).split():
                if tok and not tok.startswith(".") and not tok.startswith("$"):
                    targets.add(tok)
    return targets


def has_make_target(makefile_path: Path, target: str) -> bool:
    """Return True when target exists in makefile_path."""
    return target in parse_make_targets(makefile_path)


def resolve_suites(
    tier: str,
    only_suites: list[str] | None = None,
    skip_suites: list[str] | None = None,
) -> list[SuiteSpec]:
    """Select suites in registry order after validating tier and suite names."""
    if tier not in VALID_TIERS:
        raise ValueError(
            f"Unknown tier {tier!r}. Expected one of: {', '.join(VALID_TIERS)}"
        )

    only_set: set[str] | None = None
    if only_suites:
        unknown = [name for name in only_suites if name not in _SUITE_BY_NAME]
        if unknown:
            raise ValueError(f"Unknown suite(s): {', '.join(unknown)}")
        only_set = set(only_suites)

    skip_set: set[str] = set()
    if skip_suites:
        unknown = [name for name in skip_suites if name not in _SUITE_BY_NAME]
        if unknown:
            raise ValueError(f"Unknown suite(s) in --skip: {', '.join(unknown)}")
        skip_set = set(skip_suites)

    selected: list[SuiteSpec] = []
    for spec in SUITES:
        if only_set is not None:
            if spec.name not in only_set:
                continue
        elif tier not in spec.tiers:
            continue
        if spec.name in skip_set:
            continue
        selected.append(spec)
    return selected


def detect_skip_reason(output: str) -> str:
    """Return the skip reason from probe.sh or suite.sh output, or empty string."""
    match = _SKIP_LINE_RE.search(output)
    return match.group(1).strip() if match else ""


def load_nktest_subchecks(nktest_out_dir: Path) -> list[dict[str, Any]]:
    """Flatten nktest summary.json into suite subcheck dicts."""
    summary_path = nktest_out_dir / "summary.json"
    if not summary_path.is_file():
        return []
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    subchecks: list[dict[str, Any]] = []
    for cell in data.get("cells", []):
        cell_id = str(cell.get("cell_id", "cell"))
        func_rows = list(cell.get("functional", []))
        if func_rows:
            for row in func_rows:
                subchecks.append(
                    {
                        "name": f"{cell_id}::{row.get('name', '?')}",
                        "status": str(row.get("status", "FAIL")),
                        "duration_ms": float(row.get("duration_ms", 0.0)),
                        "detail": str(row.get("detail", "")),
                    }
                )
        else:
            subchecks.append(
                {
                    "name": cell_id,
                    "status": str(cell.get("status", "FAIL")),
                    "duration_ms": round(
                        float(cell.get("duration_s", 0.0)) * 1000.0, 2
                    ),
                    "detail": str(cell.get("error", "")),
                }
            )
    return subchecks


def _build_suite_command(
    spec: SuiteSpec,
    *,
    out_dir: Path,
    nktest_env: str,
    fuzz_secs: int,
) -> tuple[list[str], int]:
    if spec.name == "nktest-unit":
        return (
            [
                sys.executable,
                "-m",
                "pytest",
                "tools/test_e2e_run.py",
                "tools/nktest/tests/test_nktest.py",
            ],
            spec.timeout_s,
        )
    if spec.name == "nktest-micro-httpd":
        nk_out = out_dir / "nktest-micro-httpd"
        return (
            [
                sys.executable,
                "tools/nktest/nktest.py",
                "run",
                "--sample",
                "micro-httpd",
                "--variants",
                "fork-netkraft",
                "--env",
                nktest_env,
                "--suite",
                "functional",
                "--out-dir",
                str(nk_out),
            ],
            spec.timeout_s,
        )
    if spec.name == "fuzz-asan":
        return (
            ["make", f"FUZZ_SECS={fuzz_secs}", spec.make_target],
            fuzz_secs + 180,
        )
    return (["make", spec.make_target], spec.timeout_s)


def _run_probe(spec: SuiteSpec, repo_root: Path) -> str:
    """Run tests/conformance/probe.sh. Returns empty string on pass, else skip reason."""
    probe_script = repo_root / "tests" / "conformance" / "probe.sh"
    if not probe_script.is_file():
        return "tests/conformance/probe.sh not found"
    env = os.environ.copy()
    if spec.probe_mode == "qemu_tap":
        env["IMAGE_KEY"] = "qemu_image_name"
    if spec.probe_mode == "nginx":
        env["IMAGE_KEY"] = "nginx_image_name"
    if spec.probe_mode == "curl":
        env["IMAGE_KEY"] = "curl_image_name"
    proc = subprocess.run(
        ["bash", str(probe_script), spec.name],
        cwd=repo_root,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
        timeout=30,
    )
    if proc.returncode == 0:
        return ""
    reason = detect_skip_reason(proc.stdout)
    return reason or proc.stdout.strip() or f"probe exited {proc.returncode}"


def _tail_line(text: str) -> str:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for ln in lines:
        if _FAIL_LINE_RE.match(ln):
            return ln[:200]
    for ln in reversed(lines):
        if not _BOILERPLATE_RE.match(ln):
            return ln[:200]
    return lines[-1][:200] if lines else ""


def run_suite(
    spec: SuiteSpec,
    *,
    repo_root: Path,
    out_dir: Path,
    makefile_path: Path,
    nktest_env: str = "qemu",
    fuzz_secs: int = 300,
) -> SuiteResult:
    """Execute one suite and return a structured SuiteResult."""
    log_dir = out_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"{spec.name}.log"
    cmd, timeout_s = _build_suite_command(
        spec, out_dir=out_dir, nktest_env=nktest_env, fuzz_secs=fuzz_secs
    )

    if spec.make_target and not has_make_target(makefile_path, spec.make_target):
        reason = f"target '{spec.make_target}' not yet defined in Makefile"
        log_path.write_text(f"SKIP {spec.name}: {reason}\n", encoding="utf-8")
        return SuiteResult(
            name=spec.name,
            category=spec.category,
            status="SKIP",
            duration_s=0.0,
            exit_code=0,
            command=cmd,
            log_file=str(log_path),
            detail=reason,
        )

    if spec.probe_mode:
        reason = _run_probe(spec, repo_root)
        if reason:
            log_path.write_text(f"SKIP {spec.name}: {reason}\n", encoding="utf-8")
            return SuiteResult(
                name=spec.name,
                category=spec.category,
                status="SKIP",
                duration_s=0.0,
                exit_code=0,
                command=cmd,
                log_file=str(log_path),
                detail=reason,
            )

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=repo_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
            timeout=timeout_s,
        )
        duration = round(time.monotonic() - t0, 2)
        output = proc.stdout or ""
        log_path.write_text(output, encoding="utf-8")

        subchecks: list[dict[str, Any]] = []
        if spec.category == "nktest":
            subchecks = load_nktest_subchecks(out_dir / spec.name)

        if proc.returncode == 0:
            skip_reason = detect_skip_reason(output)
            if skip_reason:
                return SuiteResult(
                    name=spec.name,
                    category=spec.category,
                    status="SKIP",
                    duration_s=duration,
                    exit_code=0,
                    command=cmd,
                    log_file=str(log_path),
                    detail=skip_reason,
                    subchecks=subchecks,
                )
            return SuiteResult(
                name=spec.name,
                category=spec.category,
                status="PASS",
                duration_s=duration,
                exit_code=0,
                command=cmd,
                log_file=str(log_path),
                detail="",
                subchecks=subchecks,
            )
        return SuiteResult(
            name=spec.name,
            category=spec.category,
            status="FAIL",
            duration_s=duration,
            exit_code=proc.returncode,
            command=cmd,
            log_file=str(log_path),
            detail=_tail_line(output) or f"exit code {proc.returncode}",
            subchecks=subchecks,
        )
    except subprocess.TimeoutExpired as exc:
        duration = round(time.monotonic() - t0, 2)
        partial = exc.stdout if isinstance(exc.stdout, str) else ""
        log_path.write_text(
            partial + f"\nTIMEOUT after {timeout_s}s\n", encoding="utf-8"
        )
        return SuiteResult(
            name=spec.name,
            category=spec.category,
            status="TIMEOUT",
            duration_s=duration,
            exit_code=124,
            command=cmd,
            log_file=str(log_path),
            detail=f"timeout after {timeout_s}s",
        )
    except OSError as exc:
        duration = round(time.monotonic() - t0, 2)
        log_path.write_text(f"ERROR: {exc}\n", encoding="utf-8")
        return SuiteResult(
            name=spec.name,
            category=spec.category,
            status="ERROR",
            duration_s=duration,
            exit_code=127,
            command=cmd,
            log_file=str(log_path),
            detail=str(exc),
        )


def _write_junit_xml(junit_path: Path, tier: str, results: list[SuiteResult]) -> None:
    testsuites = ET.Element("testsuites")
    total_cases = 0
    total_failures = 0
    total_skipped = 0
    total_time = 0.0

    ts_el = ET.SubElement(testsuites, "testsuite", name=f"netkraft-e2e-{tier}")
    for r in results:
        total_time += r.duration_s
        if r.subchecks:
            for sc in r.subchecks:
                total_cases += 1
                tc = ET.SubElement(
                    ts_el,
                    "testcase",
                    classname=f"e2e.{r.category}.{r.name}",
                    name=str(sc.get("name", "?")),
                    time=f"{float(sc.get('duration_ms', 0.0)) / 1000.0:.3f}",
                )
                st = str(sc.get("status", "FAIL"))
                if st == "SKIP":
                    total_skipped += 1
                    ET.SubElement(tc, "skipped", message=str(sc.get("detail", "")))
                elif st != "PASS":
                    total_failures += 1
                    fail = ET.SubElement(
                        tc, "failure", message=str(sc.get("detail", st))
                    )
                    fail.text = str(sc.get("detail", st))
        else:
            total_cases += 1
            tc = ET.SubElement(
                ts_el,
                "testcase",
                classname=f"e2e.{r.category}",
                name=r.name,
                time=f"{r.duration_s:.3f}",
            )
            if r.status == "SKIP":
                total_skipped += 1
                ET.SubElement(tc, "skipped", message=r.detail)
            elif r.status != "PASS":
                total_failures += 1
                fail = ET.SubElement(tc, "failure", message=r.detail or r.status)
                fail.text = r.detail or r.status

    ts_el.set("tests", str(total_cases))
    ts_el.set("failures", str(total_failures))
    ts_el.set("skipped", str(total_skipped))
    ts_el.set("time", f"{total_time:.3f}")

    tree = ET.ElementTree(testsuites)
    ET.indent(tree, space="  ")
    tree.write(junit_path, encoding="utf-8", xml_declaration=True)


def write_reports(
    out_dir: Path,
    run_id: str,
    tier: str,
    host: str,
    results: list[SuiteResult],
) -> tuple[Path, Path, Path]:
    """Write summary.json, junit.xml, and summary.md to out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    passed = sum(1 for r in results if r.status == "PASS")
    skipped = sum(1 for r in results if r.status == "SKIP")
    failed = sum(1 for r in results if r.status not in ("PASS", "SKIP"))
    total_duration = round(sum(r.duration_s for r in results), 2)

    json_path = out_dir / "summary.json"
    junit_path = out_dir / "junit.xml"
    md_path = out_dir / "summary.md"

    payload = {
        "run_id": run_id,
        "tier": tier,
        "host": host,
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "duration_s": total_duration,
        "suites": [asdict(r) for r in results],
    }
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    _write_junit_xml(junit_path, tier, results)

    md_lines = [
        f"# NetKraft E2E Run `{run_id}`",
        "",
        f"- **Tier**: `{tier}`",
        f"- **Host**: `{host}`",
        f"- **Result**: {passed} passed, {skipped} skipped, {failed} failed ({len(results)} total)",
        f"- **Duration**: {total_duration:.2f} s",
        "",
        "| Suite | Category | Status | Time (s) | Detail |",
        "| :--- | :--- | :--- | ---: | :--- |",
    ]
    for r in results:
        md_lines.append(
            f"| `{r.name}` | `{r.category}` | **{r.status}** | {r.duration_s:.2f} | {r.detail} |"
        )
    if failed > 0:
        md_lines.extend(["", "## Failures", ""])
        for r in results:
            if r.status not in ("PASS", "SKIP"):
                md_lines.append(f"- `{r.name}` ({r.status}): {r.detail}")
                md_lines.append(f"  - log: `{r.log_file}`")
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return json_path, junit_path, md_path


def upload_to_fossil_uv(
    date_str: str,
    run_id: str,
    json_path: Path,
    junit_path: Path,
    md_path: Path,
) -> None:
    """Archive report files to Fossil unversioned storage."""
    for path in (json_path, junit_path, md_path):
        subprocess.run(
            [
                "fossil",
                "uv",
                "add",
                str(path),
                "--as",
                f"reports/e2e/{date_str}/{run_id}/{path.name}",
            ],
            check=True,
        )


def _csv(val: str) -> list[str]:
    return [item.strip() for item in val.split(",") if item.strip()]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="e2e_run.py",
        description="Unified NetKraft E2E test orchestrator.",
    )
    p.add_argument("--tier", choices=VALID_TIERS, default="fast")
    p.add_argument("--suite", default="", help="Comma-separated suite names to run.")
    p.add_argument("--skip", default="", help="Comma-separated suite names to skip.")
    p.add_argument("--list", action="store_true", help="List registered suites.")
    p.add_argument("--json", action="store_true", help="Emit JSON for --list.")
    p.add_argument("--dry-run", action="store_true", help="Print selected plan only.")
    p.add_argument("--out-dir", default="build/e2e", help="Report output directory.")
    p.add_argument(
        "--nktest-env",
        default="qemu",
        help="Environment passed to nktest (default: qemu).",
    )
    p.add_argument(
        "--fuzz-secs",
        type=int,
        default=300,
        help="Session budget in seconds for fuzz-asan.",
    )
    p.add_argument("--fail-fast", action="store_true", help="Stop after first failure.")
    p.add_argument("--uv", action="store_true", help="Upload reports to fossil uv.")
    p.add_argument("--run-id", default="", help="Explicit run identifier.")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list:
        rows = [
            {
                "name": s.name,
                "category": s.category,
                "tiers": list(s.tiers),
                "make_target": s.make_target,
                "probe_mode": s.probe_mode,
                "timeout_s": s.timeout_s,
            }
            for s in SUITES
        ]
        if args.json:
            print(json.dumps({"suites": rows}, indent=2))
        else:
            print(f"{'SUITE':<20} {'CATEGORY':<12} {'TIERS':<22} {'TARGET'}")
            for r in rows:
                print(
                    f"{r['name']:<20} {r['category']:<12} "
                    f"{','.join(r['tiers']):<22} {r['make_target'] or '-'}"
                )
        return 0

    selected = resolve_suites(
        args.tier,
        only_suites=_csv(args.suite) or None,
        skip_suites=_csv(args.skip) or None,
    )
    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = REPO_ROOT / out_dir

    if args.dry_run:
        makefile_path = REPO_ROOT / "Makefile"
        plan = [
            {
                "name": s.name,
                "category": s.category,
                "command": _build_suite_command(
                    s,
                    out_dir=out_dir,
                    nktest_env=args.nktest_env,
                    fuzz_secs=args.fuzz_secs,
                )[0],
                "target_present": (
                    True
                    if not s.make_target
                    else has_make_target(makefile_path, s.make_target)
                ),
            }
            for s in selected
        ]
        print(
            json.dumps(
                {
                    "dry_run": True,
                    "tier": args.tier,
                    "nktest_env": args.nktest_env,
                    "suite_count": len(plan),
                    "suites": plan,
                },
                indent=2,
            )
        )
        return 0

    now = datetime.datetime.now(datetime.timezone.utc)
    run_id = args.run_id or now.strftime("%Y%m%d-%H%M%S")
    date_str = now.strftime("%Y-%m-%d")
    host = socket.gethostname()
    makefile_path = REPO_ROOT / "Makefile"

    results: list[SuiteResult] = []
    for spec in selected:
        res = run_suite(
            spec,
            repo_root=REPO_ROOT,
            out_dir=out_dir,
            makefile_path=makefile_path,
            nktest_env=args.nktest_env,
            fuzz_secs=args.fuzz_secs,
        )
        results.append(res)
        suffix = f" ({res.detail})" if res.detail else ""
        print(f"{res.status:<7} {res.name} [{res.duration_s:.2f}s]{suffix}", flush=True)
        if args.fail_fast and res.status not in ("PASS", "SKIP"):
            break

    json_path, junit_path, md_path = write_reports(
        out_dir, run_id, args.tier, host, results
    )
    if args.uv:
        upload_to_fossil_uv(date_str, run_id, json_path, junit_path, md_path)

    passed = sum(1 for r in results if r.status == "PASS")
    skipped = sum(1 for r in results if r.status == "SKIP")
    failed = sum(1 for r in results if r.status not in ("PASS", "SKIP"))
    print(
        json.dumps(
            {
                "run_id": run_id,
                "tier": args.tier,
                "passed": passed,
                "skipped": skipped,
                "failed": failed,
                "summary_json": str(json_path),
                "junit_xml": str(junit_path),
                "summary_md": str(md_path),
            },
            indent=2,
        )
    )
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
