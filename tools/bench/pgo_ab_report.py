#!/usr/bin/env python3
"""Collect the PGO A/B measurement rounds into a report table.

Part of ticket 8b62beedd4. Reads nktest summary.json files written by
tools/nktest/nktest.py and the preload bench CSV written by
tools/bench/msi_preload_bench.sh. Groups rows by cell and arm, then
reports min, median, and spread of req/s plus medians of p50, p99, and
error counts. Prints a markdown table.

Run ids encode the arm and round: xdp-baseline-c64-r1, tap-pgo-r2,
so the grouping needs no extra metadata.

Usage:
  tools/bench/pgo_ab_report.py --nk DIR --preload OUTDIR/preload-*.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import statistics
from dataclasses import dataclass, field
from pathlib import Path

RUN_ID_RE = re.compile(
    r"^(?P<kind>xdp|tap)-(?P<arm>baseline|pgo)(?:-c(?P<c>\d+))?-r(?P<r>\d+)$"
)


@dataclass
class Sample:
    req_s: float
    p50_ms: float
    p99_ms: float
    errors: int


@dataclass
class Group:
    samples: list[Sample] = field(default_factory=list)


def parse_wrk_time(text: str) -> float:
    """Return a wrk latency string such as 280.00us as milliseconds."""
    match = re.match(r"^([0-9.]+)(us|ms|s)$", text.strip())
    if not match:
        return 0.0
    value = float(match.group(1))
    unit = match.group(2)
    if unit == "us":
        return value / 1000.0
    if unit == "s":
        return value * 1000.0
    return value


def load_nk_runs(nk_dir: Path) -> dict[str, dict[str, Group]]:
    groups: dict[str, dict[str, Group]] = {}
    for path in sorted(nk_dir.glob("*/summary.json")):
        run_id = path.parent.name
        match = RUN_ID_RE.match(run_id)
        if not match:
            continue
        arm = match.group("arm")
        data = json.loads(path.read_text(encoding="utf-8"))
        for cell in data.get("cells", []):
            # A cell passes the nktest gates only with zero wrk socket
            # errors. Rig-level failures, such as the trunk listener
            # regression on 4q cells, hit both arms equally. Keep those
            # rows so the report shows them, and let the errors column
            # carry the comparison.
            queues = cell.get("queues", "?")
            cell_name = f"{match.group('kind')}_q{queues}_c{match.group('c') or '256'}"
            errors = int(cell.get("non2xx", 0)) + int(cell.get("socket_errors", 0))
            sample = Sample(
                req_s=float(cell.get("req_s", 0.0)),
                p50_ms=float(cell.get("p50_ms", 0.0)),
                p99_ms=float(cell.get("p99_ms", 0.0)),
                errors=errors,
            )
            if cell.get("status") == "PASS":
                pass
            elif sample.req_s <= 0:
                continue
            group = groups.setdefault(cell_name, {}).setdefault(arm, Group())
            group.samples.append(sample)
    return groups


def load_preload_csv(paths: list[Path]) -> dict[str, dict[str, Group]]:
    groups: dict[str, dict[str, Group]] = {}
    for path in paths:
        with path.open(encoding="utf-8") as fh:
            for row in csv.reader(fh):
                if len(row) < 7:
                    continue
                _round, arm, req_s, p50, p99, non2xx, sockerr = row[:7]
                if arm not in ("baseline", "pgo"):
                    continue
                sample = Sample(
                    req_s=float(req_s),
                    p50_ms=parse_wrk_time(p50),
                    p99_ms=parse_wrk_time(p99),
                    errors=int(non2xx or 0) + int(sockerr or 0),
                )
                group = groups.setdefault("preload_q1_c32", {}).setdefault(arm, Group())
                group.samples.append(sample)
    return groups


def fmt_cell(group: Group | None) -> tuple[str, str, str, str, str]:
    if group is None or not group.samples:
        return ("-", "-", "-", "-", "-")
    req = [s.req_s for s in group.samples]
    p50 = [s.p50_ms for s in group.samples]
    p99 = [s.p99_ms for s in group.samples]
    errors = sum(s.errors for s in group.samples)
    low = min(req)
    med = statistics.median(req)
    spread = ((max(req) - low) / low * 100.0) if low > 0 else 0.0
    return (
        f"{low:,.0f}",
        f"{med:,.0f}",
        f"{spread:.1f}%",
        f"{statistics.median(p50):.3f}/{statistics.median(p99):.3f}",
        str(errors),
    )


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--nk", type=Path, help="dir with <run-id>/summary.json")
    ap.add_argument("--preload", type=Path, nargs="*", default=[])
    args = ap.parse_args()

    groups: dict[str, dict[str, Group]] = {}
    if args.nk:
        for name, arms in load_nk_runs(args.nk).items():
            for arm, group in arms.items():
                groups.setdefault(name, {}).setdefault(arm, Group()).samples.extend(
                    group.samples
                )
    for name, arms in load_preload_csv(args.preload).items():
        for arm, group in arms.items():
            groups.setdefault(name, {}).setdefault(arm, Group()).samples.extend(
                group.samples
            )

    print(
        "| cell | rounds | base min | base med | pgo min | pgo med | spread b/p | req/s delta | p50/p99 ms b | p50/p99 ms p | errors b/p |"
    )
    print("| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | --- | --- | --- |")
    for cell_name in sorted(groups):
        arms = groups[cell_name]
        base = arms.get("baseline")
        pgo = arms.get("pgo")
        b = fmt_cell(base)
        p = fmt_cell(pgo)
        rounds = max(len(base.samples) if base else 0, len(pgo.samples) if pgo else 0)
        delta = "-"
        if base and pgo and base.samples and pgo.samples:
            bmed = statistics.median(s.req_s for s in base.samples)
            pmed = statistics.median(s.req_s for s in pgo.samples)
            if bmed > 0:
                delta = f"{(pmed / bmed - 1.0) * 100.0:+.1f}%"
        spread = f"{b[2]}/{p[2]}"
        errors = f"{b[4]}/{p[4]}"
        print(
            f"| {cell_name} | {rounds} | {b[0]} | {b[1]} | {p[0]} | {p[1]} "
            f"| {spread} | {delta} | {b[3]} | {p[3]} | {errors} |"
        )


if __name__ == "__main__":
    main()
