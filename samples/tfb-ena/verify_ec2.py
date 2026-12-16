#!/usr/bin/env python3
"""Validate a live TFB ENA target and report JSON throughput medians."""

import argparse
import re
import statistics
import subprocess
import sys
from pathlib import Path

CONCURRENCY = (16, 64, 128, 256, 512)
REQUESTS_PER_SEC = re.compile(r"^\s*Requests/sec:\s*([0-9]+(?:\.[0-9]+)?)\s*$", re.M)
VALIDATOR = Path(__file__).with_name("scripts") / "tfb_validate.py"


def run(command):
    result = subprocess.run(command, text=True, capture_output=True, check=False)
    if result.returncode:
        if result.stdout:
            print(result.stdout, end="")
        if result.stderr:
            print(result.stderr, end="", file=sys.stderr)
        raise RuntimeError(
            "command failed with status %d: %s" % (result.returncode, " ".join(command))
        )
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="EC2 public or private address")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument(
        "--duration",
        type=int,
        default=15,
        help="duration of each wrk sample in seconds",
    )
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--wrk", default="wrk", help="wrk executable")
    args = parser.parse_args()

    if args.port < 1 or args.port > 65535:
        parser.error("port must be in the range 1..65535")
    if args.duration < 1 or args.repetitions < 1 or args.threads < 1:
        parser.error("duration, repetitions, and threads must be positive")

    target = "%s:%d" % (args.host, args.port)
    print("TFB ENA EC2 validation target %s" % target)
    run([sys.executable, str(VALIDATOR), args.host, str(args.port)])

    print("concurrency,median_requests_per_second,samples")
    for connections in CONCURRENCY:
        samples = []
        for repetition in range(args.repetitions):
            output = run(
                [
                    args.wrk,
                    "-t%d" % args.threads,
                    "-c%d" % connections,
                    "-d%ds" % args.duration,
                    "http://%s:%d/json" % (args.host, args.port),
                ]
            )
            match = REQUESTS_PER_SEC.search(output)
            if not match:
                raise RuntimeError("wrk did not report Requests/sec")
            rate = float(match.group(1))
            samples.append(rate)
            print(
                "c=%d run=%d req/s=%.2f" % (connections, repetition + 1, rate),
                file=sys.stderr,
                flush=True,
            )
        median = statistics.median(samples)
        print(
            "%d,%.2f,%s"
            % (connections, median, ";".join("%.2f" % value for value in samples)),
            flush=True,
        )

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError) as exc:
        print("TFB EC2 validation failed: %s" % exc, file=sys.stderr)
        raise SystemExit(1)
