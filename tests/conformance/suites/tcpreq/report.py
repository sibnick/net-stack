#!/usr/bin/env python3
"""Summarize pinned tcpreq JSON Lines results (ticket e6b78483e2).

Reads the default tcpreq output module file: one JSON object per
target, each holding one result object per test. Prints one TAB-
separated line per result, "STATUS<TAB>test<TAB>reason", in file
order. run.sh turns those lines into the gate report. Also prints a
final summary line with the status counts as "COUNTS<TAB>pass=..,..."
so an empty or truncated result file is visible in the report.
"""

import json
import sys

STATUS_KEYS = ("PASS", "UNK", "FAIL", "ERR", "FLTR", "DISC")


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: report.py <results.jsonl>", file=sys.stderr)
        return 2
    counts = dict.fromkeys(STATUS_KEYS, 0)
    try:
        with open(sys.argv[1], encoding="utf-8") as fh:
            for raw in fh:
                raw = raw.strip()
                if not raw:
                    continue
                target = json.loads(raw)
                for res in target.get("results", []):
                    status = res.get("status") or "?"
                    counts[status] = counts.get(status, 0) + 1
                    reason = res.get("reason") or ""
                    print(f"{status}\t{res.get('test', '?')}\t{reason}")
    except (OSError, ValueError) as exc:
        print(f"ERR\treport\t{exc}", file=sys.stderr)
        return 1
    print("COUNTS\t" + ",".join(f"{k}={counts[k]}" for k in STATUS_KEYS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
