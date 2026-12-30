"""Structured reporting (summary.json, summary.md) and serial log parsing."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


PANIC_RE = re.compile(
    r"(Unikraft\s+panic|PANIC|Page\s+fault|General\s+protection|Assertion\s+failed|Stack\s+overflow)",
    re.IGNORECASE,
)
STATS_RE = re.compile(r"NETKRAFT STATS s(?P<sid>\d+)\(cpu=\d+ .*?http_ok=(?P<http>\d+)")
LOCKSTAT_RE = re.compile(
    r"lockstat:\s+(?P<name>[a-zA-Z0-9 _>-]+?)\s+acq=(?P<acq>\d+)\s+failed=(?P<failed>\d+)"
)


@dataclass
class CellResult:
    cell_id: str
    sample: str
    env: str
    vcpus: int
    queues: int
    instance_type: str
    status: str  # PASS | FAIL | BUILD_ERR | BOOT_TIMEOUT | ERROR
    duration_s: float
    variant: str = ""
    build_hash: str = ""
    build_cached: bool = False
    smoke_ok: bool = False
    req_s: float = 0.0
    p50_ms: float = 0.0
    p99_ms: float = 0.0
    non2xx: int = 0
    socket_errors: int = 0
    guest_panic: bool = False
    shards_seen: list[int] = field(default_factory=list)
    lock_failures: dict[str, int] = field(default_factory=dict)
    bench: list[dict[str, Any]] = field(default_factory=list)
    functional: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""
    serial_log: str = ""
    workload_log: str = ""
    build_log: str = ""
    serial_tail: list[str] = field(default_factory=list)


def analyze_serial_log(text: str) -> dict[str, Any]:
    """Extract panic flag, shard counts, lockstat failures, and tail lines."""
    lines = text.splitlines()
    guest_panic = bool(PANIC_RE.search(text))
    shards: dict[int, int] = {}
    for m in STATS_RE.finditer(text):
        shards[int(m.group("sid"))] = int(m.group("http"))
    lock_failures: dict[str, int] = {}
    for m in LOCKSTAT_RE.finditer(text):
        failed = int(m.group("failed"))
        if failed > 0:
            lock_failures[m.group("name").strip()] = failed
    tail = [ln for ln in lines if ln.strip()][-15:]
    return {
        "guest_panic": guest_panic,
        "shards_seen": sorted(shards.keys()),
        "lock_failures": lock_failures,
        "serial_tail": tail,
    }


def write_reports(
    run_dir: Path, run_id: str, results: list[CellResult], skipped: list[str]
) -> tuple[Path, Path]:
    run_dir.mkdir(parents=True, exist_ok=True)
    passed = sum(1 for r in results if r.status == "PASS")
    failed = len(results) - passed

    payload = {
        "run_id": run_id,
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "skipped_passed": skipped,
        "cells": [asdict(r) for r in results],
    }
    json_path = run_dir / "summary.json"
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    md_lines = [
        f"# nktest run `{run_id}`",
        "",
        f"- **Result**: {passed}/{len(results)} passed, {failed} failed, {len(skipped)} skipped (resume)",
        "",
        "| Cell | Env | vCPU | Q | Instance | Status | Req/s | p50 (ms) | p99 (ms) | Err | Time (s) |",
        "| :--- | :--- | ---: | ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in results:
        errs = r.non2xx + r.socket_errors
        itype = r.instance_type or "-"
        md_lines.append(
            f"| `{r.cell_id}` | `{r.env}` | {r.vcpus} | {r.queues} | `{itype}` | "
            f"**{r.status}** | {r.req_s:.1f} | {r.p50_ms:.2f} | {r.p99_ms:.2f} | "
            f"{errs} | {r.duration_s:.1f} |"
        )
    if failed > 0:
        md_lines.extend(["", "## Failures", ""])
        for r in results:
            if r.status != "PASS":
                md_lines.append(
                    f"- `{r.cell_id}` ({r.status}): {r.error or 'see logs'}"
                )
                if r.serial_log:
                    md_lines.append(f"  - serial: `{r.serial_log}`")
                if r.build_log:
                    md_lines.append(f"  - build: `{r.build_log}`")

    if any(r.bench for r in results):
        md_lines.extend(
            [
                "",
                "## Bench per path",
                "",
                "The top-level Req/s column mirrors the first path.",
                "",
                "| Cell | Path | Req/s | p50 (ms) | p99 (ms) | Non-2xx | Socket errors |",
                "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for r in results:
            for row in r.bench:
                md_lines.append(
                    f"| `{r.cell_id}` | `{row.get('path', '?')}` | "
                    f"{float(row.get('req_s', 0.0)):.1f} | "
                    f"{float(row.get('p50_ms', 0.0)):.2f} | "
                    f"{float(row.get('p99_ms', 0.0)):.2f} | "
                    f"{int(row.get('non2xx', 0))} | "
                    f"{int(row.get('socket_errors', 0))} |"
                )

    if any(r.functional for r in results):
        md_lines.extend(
            [
                "",
                "## Functional checks",
                "",
                "| Cell | Check | Status | Time (ms) | Detail |",
                "| :--- | :--- | :--- | ---: | :--- |",
            ]
        )
        for r in results:
            for row in r.functional:
                md_lines.append(
                    f"| `{r.cell_id}` | `{row.get('name', '?')}` | "
                    f"**{row.get('status', '?')}** | "
                    f"{float(row.get('duration_ms', 0.0)):.1f} | "
                    f"{row.get('detail', '')} |"
                )

    md_path = run_dir / "summary.md"
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return json_path, md_path


def export_to_fossil_uv(run_id: str, json_path: Path, md_path: Path) -> None:
    """Archive summary reports to Fossil unversioned storage."""
    subprocess.run(
        [
            "fossil",
            "uv",
            "add",
            str(json_path),
            "--as",
            f"reports/nktest/{run_id}/summary.json",
        ],
        check=True,
    )
    subprocess.run(
        [
            "fossil",
            "uv",
            "add",
            str(md_path),
            "--as",
            f"reports/nktest/{run_id}/summary.md",
        ],
        check=True,
    )
