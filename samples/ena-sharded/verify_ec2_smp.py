#!/usr/bin/env python3
"""
Multi-core ENA efficiency validation for NetKraft [Ticket a7cd39829e].

Boots a prebuilt NetKraft ena-sharded unikernel (built with
-d-version=NetKraftShardsN and CONFIG_LIBUKLOCKSTAT=y) on a c6a
instance, drives it from a wrk client for one sustained run, and
reports:

- sustained req/s (client wrk) with a zero-hard-error gate;
- per-shard served-request balance from the target STATS lines;
- lock-contention counters from the target uklockstat dump. The
  ukallocbbuddy b->lock family must show failed=0; per-core pools
  take no cross-core acquisitions.

Run once per shard count on the same instance type. Efficiency is
thr_N / (N * thr_1); pass --baseline THR to print eff(N) directly.

Cost shape: one c6a.xlarge target + one c6a.large client for about
12 minutes per run, plus one temporary EBS snapshot.
"""

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import verify_ec2 as v  # noqa: E402  reuse disk/upload/AMI/launch/monitor

TARGET_TYPE = os.environ.get("SMP_TARGET_TYPE", "c6a.xlarge")
CLIENT_TYPE = os.environ.get("SMP_CLIENT_TYPE", "c6a.large")

USER_DATA = """#!/bin/bash
exec > >(tee -a /root/diag.txt) 2>&1
echo "=== CLIENT_START $(date) ==="
cd /root
nohup python3 -m http.server 80 >/root/httpd.log 2>&1 &
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/tmp/apt.log 2>&1
apt-get install -y -qq wrk >>/tmp/apt.log 2>&1
if ! command -v wrk >/dev/null; then
    echo "GATE_FAIL wrk missing"; tail -5 /tmp/apt.log
    echo '{"lrz": 0, "fatal": "wrk_missing"}' > /root/result.json
    echo ALL_DONE; exit 0
fi
UK_OK=0
for i in $(seq 1 45); do
    CODE=$(curl -s -o /dev/null --max-time 2 -w "%{http_code}" http://{ip}:8080/ || echo 000)
    if [ "$CODE" = "200" ]; then UK_OK=1; echo "TARGET_READY try=$i"; break; fi
    sleep 2
done
if [ "$UK_OK" != "1" ]; then
    echo "GATE_FAIL target health timeout"
    echo '{"lrz": 0, "fatal": "target_health_timeout"}' > /root/result.json
    echo ALL_DONE; exit 0
fi
echo "WARMUP_START $(date)"
wrk -t4 -c{conns} -d15s http://{ip}:8080/ 2>&1 | grep -E "Requests/sec|Socket errors"
echo "COOLDOWN_START $(date)"
sleep 30
echo "LOAD_START $(date +%s)"
wrk -t8 -c{conns} -d{dur}s --latency http://{ip}:8080/ > /root/wrk.txt 2>&1
echo "LOAD_RC=$? LOAD_END $(date +%s)"
cat /root/wrk.txt
# Let the guest uklockstat dump (DUMP_DELAY_SEC) land before teardown.
sleep 90
python3 - <<'PY' > /root/result.json
import re
txt = open("/root/wrk.txt").read()
def g(pat, cast=float, default=0.0):
    m = re.search(pat, txt)
    return cast(m.group(1)) if m else default
import json
print(json.dumps({
    "lrz": g(r"Requests/sec:\\s+([0-9.]+)"),
    "non2xx": g(r"non-2xx or 3xx responses: (\\d+)", int),
    "err_connect": g(r"Socket errors: connect (\\d+)", int),
    "err_read": g(r", read (\\d+)", int),
    "err_write": g(r", write (\\d+)", int),
    "err_timeout": g(r", timeout (\\d+)", int),
}))
PY
cat /root/result.json
echo ALL_DONE
"""

STATS_LINE_RE = re.compile(
    r"NETKRAFT STATS s(?P<sid>\d+)\(cpu=\d+ .*?http_ok=(?P<http>\d+)"
)
LOCKSTAT_RE = re.compile(
    r"lockstat: (?P<name>[a-zA-Z >-]+) acq=(?P<acq>\d+) failed=(?P<failed>\d+)"
)


def run(args):
    build_dir = Path(args.build_dir)
    build_dir.mkdir(parents=True, exist_ok=True)

    kernel = Path(args.kernel)
    print(f"[STEP] disk image for {kernel}")
    disk = v.create_bootable_disk(kernel, build_dir)
    snapshot_id = v.upload_ebs_snapshot(disk, build_dir)
    ami_id = v.register_ami(snapshot_id)

    target_id = client_id = None
    failures = []
    try:
        print(f"[STEP] launching target {TARGET_TYPE} shards={args.shards}")
        target_id, _ = v.launch_instance(
            ami_id, TARGET_TYPE, v.TARGET_PRIVATE_IP, "nk-smp-target"
        )
        print(f"[STEP] launching client {CLIENT_TYPE} conns={args.conns}")
        client_id, client_pub = v.launch_instance(
            v.UBUNTU_AMI,
            CLIENT_TYPE,
            v.CLIENT_PRIVATE_IP,
            "nk-smp-client",
            user_data=(
                USER_DATA.replace("{ip}", v.TARGET_PRIVATE_IP)
                .replace("{conns}", str(args.conns))
                .replace("{dur}", str(args.dur))
            ),
        )
        diag, result, _ = v.monitor_run(target_id, client_pub, build_dir, timeout_s=900)
        # Final console after the uklockstat dump window.
        console = v.get_console_log(target_id)
        (build_dir / "target_console.log").write_text(console, encoding="utf-8")
        if len(console) < len(_):
            console = _  # keep the longer capture
    finally:
        v.cleanup_resources(
            [i for i in (target_id, client_id) if i], ami_id, snapshot_id
        )

    if "ALL_DONE" not in diag:
        failures.append("client did not print ALL_DONE")
    if not result:
        failures.append("client result.json missing")
    else:
        if result.get("fatal"):
            failures.append(f"client fatal: {result['fatal']}")
        for k in ("err_connect", "err_read", "err_write", "non2xx"):
            if result.get(k, 1) != 0:
                failures.append(f"{k}={result.get(k)} != 0")

    # Per-shard served balance from cumulative STATS.
    per_shard = {}
    for line in console.splitlines():
        m = STATS_LINE_RE.search(line)
        if m:
            per_shard[int(m.group("sid"))] = int(m.group("http"))
    if not per_shard:
        failures.append("no NETKRAFT STATS lines in target console")
    if "NETKRAFT ENA FAIL" in console:
        failures.append("target console shows NETKRAFT ENA FAIL")
    if per_shard:
        total = sum(per_shard.values())
        for s in range(args.shards):
            share = per_shard.get(s, 0) / total if total else 0
            print(f"[SHARD] s{s} http_ok={per_shard.get(s, 0)} share={share:.3f}")
            if share < 0.15:
                failures.append(f"shard {s} share {share:.3f} < 0.15")

    # uklockstat families: b->lock must show zero contention.
    fams = {}
    for line in console.splitlines():
        m = LOCKSTAT_RE.search(line)
        if m:
            fams[m.group("name").strip()] = (
                int(m.group("acq")),
                int(m.group("failed")),
            )
    if not fams:
        if args.no_lockstat:
            print("[LOCKSTAT] skipped (--no-lockstat)")
        else:
            failures.append("no lockstat dump in target console")
    for name, (acq, failed) in sorted(fams.items()):
        print(f"[LOCKSTAT] {name}: acq={acq} failed={failed}")
    if not args.no_lockstat:
        b = fams.get("ukallocbbuddy b->lock")
        if b is None:
            failures.append("ukallocbbuddy b->lock family missing")
        elif b[1] != 0:
            failures.append(f"b->lock failed={b[1]} != 0")

    lrz = float(result.get("lrz", 0)) if result else 0.0
    thr_per_core = lrz / args.shards
    print(
        f"[RESULT] shards={args.shards} conns={args.conns} "
        f"lrz={lrz:.1f} req/s per-core={thr_per_core:.1f}"
    )
    if args.baseline:
        eff = lrz / (args.shards * args.baseline)
        print(
            f"[RESULT] eff({args.shards}) = {eff * 100:.1f}% "
            f"(baseline 1-core {args.baseline:.1f} req/s)"
        )
        if eff < 0.5:
            failures.append(f"eff({args.shards})={eff:.3f} < 0.50")

    out = build_dir / f"smp{args.shards}_result.json"
    out.write_text(
        json.dumps(
            {
                "shards": args.shards,
                "conns": args.conns,
                "lrz": lrz,
                "per_shard_http_ok": per_shard,
                "lockstat": fams,
                "client": result,
                "failures": failures,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    if failures:
        print("[GATE] FAIL")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("[GATE] PASS")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--shards", type=int, required=True, choices=[1, 2, 4])
    ap.add_argument("--conns", type=int, required=True)
    ap.add_argument("--dur", type=int, default=45)
    ap.add_argument(
        "--baseline",
        type=float,
        default=0.0,
        help="single-core req/s, to print and gate eff(N)",
    )
    ap.add_argument(
        "--no-lockstat",
        action="store_true",
        help="kernel built without CONFIG_LIBUKLOCKSTAT: skip the "
        "lockstat dump gates (checked-arithmetic A/B runs).",
    )
    ap.add_argument("--build-dir", default="workdir/smp")
    sys.exit(run(ap.parse_args()))


if __name__ == "__main__":
    main()
