"""Workload execution (smoke, bench, stress) and wrk output parsing."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import SampleSpec
from .functional import FunctionalConfig, format_url_host, run_functional_suite


REQ_SEC_RE = re.compile(r"Requests/sec:\s*([0-9]+(?:\.[0-9]+)?)")
LAT_P50_RE = re.compile(r"^\s*50%\s+([0-9.]+)(us|ms|s)\s*$", re.MULTILINE)
LAT_P99_RE = re.compile(r"^\s*99%\s+([0-9.]+)(us|ms|s)\s*$", re.MULTILINE)
NON2XX_RE = re.compile(r"Non-2xx or 3xx responses:\s*(\d+)", re.IGNORECASE)
SOCK_ERR_RE = re.compile(
    r"Socket errors:\s*connect\s*(\d+),\s*read\s*(\d+),\s*write\s*(\d+),\s*timeout\s*(\d+)"
)


@dataclass
class WorkloadOutcome:
    smoke_ok: bool = False
    req_s: float = 0.0
    p50_ms: float = 0.0
    p99_ms: float = 0.0
    non2xx: int = 0
    socket_errors: int = 0
    error: str = ""
    raw_log: str = ""
    # Per-path bench rows: {"path", "req_s", "p50_ms", "p99_ms",
    # "non2xx", "socket_errors"}. The top-level metrics mirror the
    # first row so single-path runs report unchanged.
    bench: list[dict[str, Any]] = field(default_factory=list)
    functional_ok: bool = True
    functional: list[dict[str, Any]] = field(default_factory=list)


def build_functional_config(
    sample: SampleSpec, overrides: dict[str, Any] | None = None
) -> FunctionalConfig:
    """Build a FunctionalConfig from SampleSpec defaults and matrix overrides."""
    base: dict[str, Any] = {
        "health_path": sample.health_path,
        "health_expect_status": sample.health_expect_status,
        "health_expect_regex": sample.health_expect_regex,
        "download_path": sample.functional_download_path,
        "download_min_bytes": sample.functional_download_min_bytes,
        "download_sha256": sample.functional_download_sha256,
        "upload_path": sample.functional_upload_path,
        "upload_bytes": sample.functional_upload_bytes,
        "upload_verify_sha256": sample.functional_upload_verify_sha256,
        "tcp_echo_port": sample.functional_tcp_echo_port,
        "udp_echo_port": sample.functional_udp_echo_port,
    }
    if overrides:
        valid = set(FunctionalConfig.__dataclass_fields__.keys())
        for k, v in overrides.items():
            if k in valid:
                base[k] = v
    return FunctionalConfig(**base)


def _to_ms(value: float, unit: str) -> float:
    if unit == "us":
        return round(value / 1000.0, 3)
    if unit == "s":
        return round(value * 1000.0, 3)
    return round(value, 3)


def parse_wrk_output(text: str) -> dict[str, Any]:
    req_m = REQ_SEC_RE.search(text)
    p50_m = LAT_P50_RE.search(text)
    p99_m = LAT_P99_RE.search(text)
    non2xx_m = NON2XX_RE.search(text)
    sock_m = SOCK_ERR_RE.search(text)

    sock_errs = sum(int(sock_m.group(i)) for i in range(1, 5)) if sock_m else 0
    return {
        "req_s": float(req_m.group(1)) if req_m else 0.0,
        "p50_ms": _to_ms(float(p50_m.group(1)), p50_m.group(2)) if p50_m else 0.0,
        "p99_ms": _to_ms(float(p99_m.group(1)), p99_m.group(2)) if p99_m else 0.0,
        "non2xx": int(non2xx_m.group(1)) if non2xx_m else 0,
        "socket_errors": sock_errs,
    }


def wait_for_http_ready(
    host: str,
    port: int,
    sample: SampleSpec,
    timeout_s: float = 45.0,
) -> tuple[bool, str]:
    url = f"http://{format_url_host(host)}:{port}{sample.health_path}"
    deadline = time.monotonic() + timeout_s
    last_err = "timeout"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                if resp.status == sample.health_expect_status:
                    if not sample.health_expect_regex or re.search(
                        sample.health_expect_regex, body
                    ):
                        return True, f"HTTP {resp.status} ok"
                    last_err = f"body mismatch: {body[:120]!r}"
                else:
                    last_err = f"status {resp.status} != {sample.health_expect_status}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.5)
    return False, last_err


def parse_bench_entry(entry: str) -> dict[str, str]:
    """Split a bench path entry into method and path.

    "/user/42" routes a GET; "POST /user" routes a POST. Only these
    two shapes are accepted.
    """
    parts = entry.split(None, 1)
    if len(parts) == 2 and parts[0].isupper() and parts[1].startswith("/"):
        return {"method": parts[0], "path": parts[1]}
    if entry.startswith("/"):
        return {"method": "GET", "path": entry}
    raise ValueError(
        f"bench path entry must be '/path' or 'METHOD /path', got {entry!r}"
    )


def run_host_workload(
    host: str,
    port: int,
    sample: SampleSpec,
    suites: tuple[str, ...],
    wrk_bin: str = "wrk",
    bench_conns: int = 64,
    bench_dur_s: int = 15,
    bench_threads: int = 4,
    ready_timeout_s: float = 45.0,
    bench_paths: list[str] | None = None,
    wrk_log_dir: Path | None = None,
    ipv6_host: str = "",
    ipv6_port: int = 0,
    functional_overrides: dict[str, Any] | None = None,
) -> WorkloadOutcome:
    """Run smoke/functional/bench/stress suites directly from the local host."""
    logs: list[str] = []
    outcome = WorkloadOutcome()

    ok, msg = wait_for_http_ready(host, port, sample, timeout_s=ready_timeout_s)
    logs.append(f"[READY] ok={ok} msg={msg}")
    if not ok:
        outcome.error = f"boot/health timeout: {msg}"
        outcome.raw_log = "\n".join(logs) + "\n"
        return outcome

    outcome.smoke_ok = True
    url = f"http://{format_url_host(host)}:{port}{sample.health_path}"

    if "smoke" in suites:
        for i in range(5):
            try:
                with urllib.request.urlopen(url, timeout=5.0) as resp:
                    _ = resp.read()
                    if resp.status != sample.health_expect_status:
                        outcome.smoke_ok = False
                        outcome.non2xx += 1
                        logs.append(f"[SMOKE {i}] bad status {resp.status}")
            except Exception as exc:
                outcome.smoke_ok = False
                outcome.socket_errors += 1
                logs.append(f"[SMOKE {i}] error: {exc}")
        logs.append(f"[SMOKE] ok={outcome.smoke_ok}")
        if ipv6_host and ipv6_port > 0:
            ok6, msg6 = wait_for_http_ready(
                ipv6_host, ipv6_port, sample, timeout_s=15.0
            )
            logs.append(f"[SMOKE6] ok={ok6} msg={msg6}")
            if not ok6:
                outcome.smoke_ok = False
                outcome.socket_errors += 1
                if not outcome.error:
                    outcome.error = f"ipv6 smoke failed: {msg6}"

    if "functional" in suites:
        fcfg = build_functional_config(sample, functional_overrides)
        func_ok, func_checks, func_log = run_functional_suite(
            host,
            port,
            fcfg,
            ipv6_host=ipv6_host,
            ipv6_port=ipv6_port,
        )
        outcome.functional_ok = func_ok
        outcome.functional = func_checks
        logs.append(func_log)
        if not func_ok and not outcome.error:
            failed = [c["name"] for c in func_checks if c["status"] == "FAIL"]
            outcome.error = f"functional checks failed: {', '.join(failed)}"

    if "bench" in suites or "stress" in suites:
        dur = bench_dur_s * 2 if "stress" in suites else bench_dur_s
        conns = max(bench_conns, 128) if "stress" in suites else bench_conns
        entries = [parse_bench_entry(e) for e in (bench_paths or [sample.health_path])]
        for idx, entry in enumerate(entries):
            cmd = [
                wrk_bin,
                f"-t{bench_threads}",
                f"-c{conns}",
                f"-d{dur}s",
                "--latency",
                f"http://{host}:{port}{entry['path']}",
            ]
            if entry["method"] != "GET":
                if wrk_log_dir is None:
                    raise ValueError("wrk_log_dir required for non-GET bench paths")
                lua = wrk_log_dir / f"bench-{idx}.lua"
                lua.write_text(f"wrk.method = '{entry['method']}'\n", encoding="utf-8")
                cmd += ["-s", str(lua)]
            logs.append(f"[WRK {idx}] {' '.join(cmd)}")
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
            )
            logs.append(proc.stdout)
            if wrk_log_dir is not None:
                (wrk_log_dir / f"wrk-{idx}.log").write_text(
                    proc.stdout, encoding="utf-8"
                )
            parsed = parse_wrk_output(proc.stdout)
            label = (
                entry["path"]
                if entry["method"] == "GET"
                else f"{entry['method']} {entry['path']}"
            )
            outcome.bench.append({"path": label, **parsed})
            # Error counters span every path: a clean first path must
            # not mask a broken route on another path.
            outcome.non2xx += parsed["non2xx"]
            outcome.socket_errors += parsed["socket_errors"]
            # The first path is the primary row: the top-level latency
            # and throughput keep their single-URL meaning.
            if idx == 0:
                outcome.req_s = parsed["req_s"]
                outcome.p50_ms = parsed["p50_ms"]
                outcome.p99_ms = parsed["p99_ms"]
                if proc.returncode != 0:
                    outcome.error = f"wrk exited with code {proc.returncode}"

    outcome.raw_log = "\n".join(logs) + "\n"
    return outcome


def render_cloud_client_script(
    target_ip: str,
    target_port: int,
    sample: SampleSpec,
    suites: tuple[str, ...],
    bench_conns: int = 64,
    bench_dur_s: int = 15,
    bench_threads: int = 4,
    serve_http: bool = True,
) -> str:
    """Render an Ubuntu cloud-init startup script for ephemeral EC2/GCP client VMs."""
    do_bench = "1" if ("bench" in suites or "stress" in suites) else "0"
    dur = bench_dur_s * 2 if "stress" in suites else bench_dur_s
    conns = max(bench_conns, 128) if "stress" in suites else bench_conns
    http_line = (
        "nohup python3 -m http.server 80 >/root/httpd.log 2>&1 &" if serve_http else ""
    )

    return f"""#!/bin/bash
set -u
exec > >(tee -a /root/diag.txt) 2>&1
echo "=== NKTEST_CLIENT_START $(date -Is) ==="
cd /root
{http_line}
export DEBIAN_FRONTEND=noninteractive
if [ "{do_bench}" = "1" ] && ! command -v wrk >/dev/null 2>&1; then
  apt-get update -qq >/tmp/apt.log 2>&1
  apt-get install -y -qq wrk curl >>/tmp/apt.log 2>&1 || true
fi

URL="http://{target_ip}:{target_port}{sample.health_path}"
READY=0
for i in $(seq 1 60); do
  CODE=$(curl -s -o /root/health.body --max-time 2 -w "%{{http_code}}" "$URL" || echo 000)
  if [ "$CODE" = "{sample.health_expect_status}" ]; then
    READY=1
    echo "TARGET_READY try=$i"
    break
  fi
  sleep 2
done

if [ "$READY" != "1" ]; then
  echo '{{"smoke_ok": false, "error": "target_health_timeout"}}' > /root/result.json
  echo "NKTEST_RESULT_JSON:$(cat /root/result.json)"
  echo "ALL_DONE"
  exit 0
fi

SMOKE_ERR=0
for i in 1 2 3 4 5; do
  CODE=$(curl -s -o /dev/null --max-time 5 -w "%{{http_code}}" "$URL" || echo 000)
  if [ "$CODE" != "{sample.health_expect_status}" ]; then
    SMOKE_ERR=$((SMOKE_ERR + 1))
  fi
done

if [ "{do_bench}" = "1" ] && command -v wrk >/dev/null 2>&1; then
  wrk -t2 -c16 -d5s "$URL" >/dev/null 2>&1 || true
  wrk -t{bench_threads} -c{conns} -d{dur}s --latency "$URL" > /root/wrk.txt 2>&1 || true
  cat /root/wrk.txt
else
  : > /root/wrk.txt
fi

SMOKE_ERR="$SMOKE_ERR" python3 - <<'PY' > /root/result.json
import json, os, re
txt = open("/root/wrk.txt").read()
def to_ms(v, u):
    return round(v / 1000.0, 3) if u == "us" else (round(v * 1000.0, 3) if u == "s" else round(v, 3))
req_m = re.search(r"Requests/sec:\\s*([0-9.]+)", txt)
p50_m = re.search(r"^\\s*50%\\s+([0-9.]+)(us|ms|s)\\s*$", txt, re.M)
p99_m = re.search(r"^\\s*99%\\s+([0-9.]+)(us|ms|s)\\s*$", txt, re.M)
n2_m = re.search(r"Non-2xx or 3xx responses:\\s*(\\d+)", txt, re.I)
se_m = re.search(r"Socket errors:\\s*connect\\s*(\\d+),\\s*read\\s*(\\d+),\\s*write\\s*(\\d+),\\s*timeout\\s*(\\d+)", txt)
out = {{
    "smoke_ok": int(os.environ.get("SMOKE_ERR", "1")) == 0,
    "req_s": float(req_m.group(1)) if req_m else 0.0,
    "p50_ms": to_ms(float(p50_m.group(1)), p50_m.group(2)) if p50_m else 0.0,
    "p99_ms": to_ms(float(p99_m.group(1)), p99_m.group(2)) if p99_m else 0.0,
    "non2xx": int(n2_m.group(1)) if n2_m else 0,
    "socket_errors": sum(int(se_m.group(i)) for i in range(1, 5)) if se_m else 0,
    "error": "",
}}
print(json.dumps(out))
PY
echo "NKTEST_RESULT_JSON:$(cat /root/result.json)"
echo "ALL_DONE"
"""


def remote_bench_script() -> str:
    """Python script run on a remote host to bench every configured path.

    Reads environment variables: RUN_DIR, BENCH_JSON (list of
    {"method","path"}), WRK_BIN, WRK_LOG, THREADS, CONNS, DUR, TARGET,
    SMOKE_ERR, plus monitors: SERVER_PID (server or VM pid; CPU busy%
    is sampled from /proc during each path), HEALTH_URL and
    HEALTH_EXPECT (liveness probe after each path). For a remote
    server, SERVER_STAT_CMD replaces the /proc read: a shell command
    that prints /proc/<pid>/stat over ssh, so the generator can run
    on another machine. SMOKE_PROBES (default 0) runs that many local
    health fetches before benching and folds them into smoke_ok, so a
    local generator owns the smoke suite too. Writes one wrk-<i>.log
    per path and prints one JSON object: per-path rows under "bench"
    (each with health_after and server_busy_pct), plus legacy
    top-level metrics mirroring the first path with error counters
    summed over all paths. A cell where every probe fails at 0 req/s
    is reported as a dead target, not a number.

    Kept as a plain string so brace-heavy Python needs no f-string
    escaping.
    """
    return r"""
import json, os, re, subprocess, time

def parse(txt):
    def to_ms(v, u):
        return round(v / 1000.0, 3) if u == "us" else (round(v * 1000.0, 3) if u == "s" else round(v, 3))
    req_m = re.search(r"Requests/sec:\s*([0-9.]+)", txt)
    p50_m = re.search(r"^\s*50%\s+([0-9.]+)(us|ms|s)\s*$", txt, re.M)
    p99_m = re.search(r"^\s*99%\s+([0-9.]+)(us|ms|s)\s*$", txt, re.M)
    n2_m = re.search(r"Non-2xx or 3xx responses:\s*(\d+)", txt, re.I)
    se_m = re.search(r"Socket errors:\s*connect\s*(\d+),\s*read\s*(\d+),\s*write\s*(\d+),\s*timeout\s*(\d+)", txt)
    return {
        "req_s": float(req_m.group(1)) if req_m else 0.0,
        "p50_ms": to_ms(float(p50_m.group(1)), p50_m.group(2)) if p50_m else 0.0,
        "p99_ms": to_ms(float(p99_m.group(1)), p99_m.group(2)) if p99_m else 0.0,
        "non2xx": int(n2_m.group(1)) if n2_m else 0,
        "socket_errors": sum(int(se_m.group(i)) for i in range(1, 5)) if se_m else 0,
    }

run_dir = os.environ["RUN_DIR"]
entries = json.loads(os.environ["BENCH_JSON"])
bench = []
probe_fail = 0
# CPU busy% of the sampled server pid (/proc/<pid>/stat) per bench
# path. A dead server under load reads ~0; a real single-threaded
# server at saturation reads ~100. Missing sample -> -1.
cpu_busy_pct = []
srv_pid = int(os.environ.get("SERVER_PID", "0"))
# Remote server: print /proc/<pid>/stat over ssh instead of reading it.
srv_stat_cmd = os.environ.get("SERVER_STAT_CMD", "")
clk = os.sysconf("SC_CLK_TCK")


def server_busy():
    if srv_stat_cmd:
        try:
            out = subprocess.run(
                srv_stat_cmd, shell=True, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, text=True, timeout=10,
            ).stdout
        except Exception:
            return -1.0
        if ") " not in out:
            return -1.0
    elif srv_pid > 0:
        try:
            with open("/proc/%d/stat" % srv_pid) as fh:
                out = fh.read()
        except OSError:
            return -1.0
    else:
        return -1.0
    # /proc field 14+15 (0-based 11+12 after the comm field) are
    # utime+stime in clock ticks.
    fields = out.rsplit(") ", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / clk  # seconds


def probe():
    # Reachability probe after each bench path: catches a server that
    # died or hung while loaded, which wrk counters alone hide (its
    # socket errors just grow). Uses urllib (no curl dependency).
    url = os.environ.get("HEALTH_URL", "")
    expect = os.environ.get("HEALTH_EXPECT", "200")
    if not url:
        return True
    try:
        import urllib.request
        with urllib.request.urlopen(url, timeout=5) as resp:
            return str(resp.status) == expect
    except Exception:
        return False


# A local generator owns the smoke suite: probe the target before
# any load so the smoke count measures the same path wrk will drive.
smoke_err = int(os.environ.get("SMOKE_ERR", "1"))
for _ in range(int(os.environ.get("SMOKE_PROBES", "0"))):
    if not probe():
        smoke_err += 1

for idx, e in enumerate(entries):
    args = [os.environ["WRK_BIN"],
            "-t" + os.environ["THREADS"],
            "-c" + os.environ["CONNS"],
            "-d" + os.environ["DUR"] + "s",
            "--latency", os.environ["TARGET"] + e["path"]]
    if e["method"] != "GET":
        lua = os.path.join(run_dir, "bench-%d.lua" % idx)
        with open(lua, "w") as fh:
            fh.write("wrk.method = '%s'\n" % e["method"])
        args += ["-s", lua]
    log = os.path.join(run_dir, "wrk-%d.log" % idx)
    t_cpu0 = server_busy()
    t0 = time.monotonic()
    with open(log, "w") as fh:
        try:
            subprocess.run(args, stdout=fh, stderr=subprocess.STDOUT)
        except OSError as exc:
            fh.write("wrk run failed: %s\n" % exc)
    busy = server_busy()
    if busy < 0:
        cpu_busy_pct.append(-1.0)
    else:
        cpu_busy_pct.append(round(100.0 * (busy - t_cpu0) / max(time.monotonic() - t0, 0.01), 1))
    ok = probe()
    if not ok:
        probe_fail += 1
    with open(log) as fh:
        row = parse(fh.read())
    row["path"] = e["path"] if e["method"] == "GET" else e["method"] + " " + e["path"]
    row["health_after"] = ok
    row["server_busy_pct"] = cpu_busy_pct[-1]
    bench.append(row)

first = bench[0] if bench else parse("")
out = {k: first[k] for k in ("req_s", "p50_ms", "p99_ms")}
# Error counters span every bench path: one clean path must not hide
# another path's broken route.
out["non2xx"] = sum(r["non2xx"] for r in bench)
out["socket_errors"] = sum(r["socket_errors"] for r in bench)
out["smoke_ok"] = smoke_err == 0
out["bench"] = bench
out["probe_fail"] = probe_fail
# Classify a collapsed cell: wrk returned but the target answers no
# more, with no throughput. That is a dead target (bind failure,
# crash under load, stale process holding the device), not a slow
# stack, and the run must not be recorded as a number.
err = ""
if bench and probe_fail == len(bench) and out["req_s"] < 1.0:
    err = "target dead during bench: health probe failed after every path with 0 req/s"
    out["smoke_ok"] = False
elif probe_fail:
    err = "health probe failed after %d bench path(s)" % probe_fail
# Expected vs real resources: a bench under these parameters must
# drive the server hard. If it never crossed the expected busy floor
# on any sampled path, the load never reached the server (wrong
# target, half-dead cell, misconfigured bench) and the number is
# suspect. Paths without a sample (-1) are ignored.
expect_min = float(os.environ.get("EXPECT_BUSY_MIN", "50"))
sampled = [b for b in cpu_busy_pct if b >= 0]
out["server_busy_pct"] = max(sampled) if sampled else -1.0
if not err and sampled and out["req_s"] >= 1.0 and max(sampled) < expect_min:
    err = ("load anomaly: server peaked at %.1f%% of one core, expected "
           ">= %.0f%%; the bench did not load the server as the "
           "topology implies" % (max(sampled), expect_min))
    out["smoke_ok"] = False
out["error"] = err
src = os.path.join(run_dir, "wrk-0.log")
if os.path.exists(src):
    with open(os.environ["WRK_LOG"], "w") as dst, open(src) as fh:
        dst.write(fh.read())
print(json.dumps(out))
"""


def generator_bench(
    *,
    target: str,
    bench_entries: list[dict[str, str]],
    run_dir: Path,
    wrk_bin: str,
    threads: int,
    conns: int,
    dur_s: int,
    health_url: str,
    health_expect: int,
    expect_busy_min: float = 50.0,
    server_stat_cmd: str = "",
    smoke_probes: int = 0,
    timeout_s: int = 600,
) -> dict[str, Any]:
    """Run the bench suite on this machine against a remote server.

    Runs remote_bench_script() locally: wrk and the health probes
    come from this machine across the network, and server CPU comes
    from server_stat_cmd, a shell command that prints the server's
    /proc/<pid>/stat (ssh cat on the server host). Writes wrk-<i>.log
    and wrk.log into run_dir and returns the parsed result dict.
    """
    run_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(
        {
            "RUN_DIR": str(run_dir),
            "BENCH_JSON": json.dumps(bench_entries, separators=(",", ":")),
            "WRK_BIN": wrk_bin,
            "WRK_LOG": str(run_dir / "wrk.log"),
            "THREADS": str(threads),
            "CONNS": str(conns),
            "DUR": str(dur_s),
            "TARGET": target,
            "SMOKE_ERR": "0",
            "SMOKE_PROBES": str(smoke_probes),
            "HEALTH_URL": health_url,
            "HEALTH_EXPECT": str(health_expect),
            "EXPECT_BUSY_MIN": str(expect_busy_min),
            "SERVER_STAT_CMD": server_stat_cmd,
        }
    )
    try:
        proc = subprocess.run(
            ["python3", "-c", remote_bench_script()],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return {
            "smoke_ok": False,
            "error": f"local generator timed out after {timeout_s}s",
        }
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("{"):
            return json.loads(line)
    tail = proc.stdout.strip().splitlines()
    detail = tail[-1] if tail else f"rc={proc.returncode}"
    return {"smoke_ok": False, "error": f"local generator failed: {detail}"}
