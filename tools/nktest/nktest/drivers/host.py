"""Linux host-platform driver (Running Without Unikraft via netkraft.plat.host)."""

from __future__ import annotations

import json
import shlex
import socket
import subprocess
import time
from dataclasses import asdict
from pathlib import Path

from ..builder import BuildArtifact
from ..config import EnvConfig, HostConfig, SampleSpec
from ..functional import __file__ as FUNCTIONAL_SCRIPT_PATH
from ..planner import MatrixCell
from ..workloads import (
    WorkloadOutcome,
    build_functional_config,
    parse_bench_entry,
    parse_wrk_output,
    remote_bench_script,
    run_host_workload,
)
from . import Driver, RunOptions


def _check_tcp_echo(ip: str, port: int = 7, timeout_s: float = 3.0) -> tuple[bool, str]:
    payload = b"nktest-tcp-echo\n"
    try:
        with socket.create_connection((ip, port), timeout=timeout_s) as sock:
            sock.settimeout(timeout_s)
            sock.sendall(payload)
            got = sock.recv(len(payload))
            if got == payload:
                return True, "tcp echo ok"
            return False, f"tcp echo mismatch: {got!r}"
    except Exception as exc:
        return False, f"tcp echo error: {exc}"


def _check_udp_echo(ip: str, port: int = 7, timeout_s: float = 3.0) -> tuple[bool, str]:
    payload = b"nktest-udp-echo"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout_s)
            sock.sendto(payload, (ip, port))
            got, _ = sock.recvfrom(256)
            if got == payload:
                return True, "udp echo ok"
            return False, f"udp echo mismatch: {got!r}"
    except Exception as exc:
        return False, f"udp echo error: {exc}"


class HostDriver(Driver):
    """Runs build/netkraft_host directly on Linux without Unikraft or QEMU."""

    def execute_cell(
        self,
        cell: MatrixCell,
        sample: SampleSpec,
        artifact: BuildArtifact,
        env_cfg: EnvConfig,
        cell_dir: Path,
        opts: RunOptions,
    ) -> tuple[WorkloadOutcome, str]:
        alias = cell.host_alias
        if alias == "loopback":
            return self._run_local_loopback(artifact, cell_dir)
        if alias:
            host_cfg = env_cfg.hosts.get(alias) or HostConfig(
                name=alias, ssh_target=alias
            )
            return self._run_remote_tap(
                cell, sample, artifact, host_cfg, cell_dir, opts
            )
        return self._run_local_tap(cell, sample, artifact, env_cfg, cell_dir, opts)

    def _run_local_loopback(
        self, artifact: BuildArtifact, cell_dir: Path
    ) -> tuple[WorkloadOutcome, str]:
        """Unprivileged liveness check using private socketpair loopback."""
        serial_path = cell_dir / "serial.log"
        proc: subprocess.Popen[str] | None = None
        try:
            with open(serial_path, "w", encoding="utf-8") as ser_fh:
                proc = subprocess.Popen(
                    [str(artifact.kernel_path)],
                    stdin=subprocess.DEVNULL,
                    stdout=ser_fh,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                time.sleep(1.5)
                rc = proc.poll()
                if rc is not None:
                    outcome = WorkloadOutcome(
                        smoke_ok=False,
                        error=f"netkraft_host exited early with code {rc}",
                        raw_log=f"[LOOPBACK] early exit rc={rc}\n",
                    )
                else:
                    outcome = WorkloadOutcome(
                        smoke_ok=True,
                        raw_log="[LOOPBACK] netkraft_host stayed alive for 1.5s\n",
                    )
        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()

        serial_text = (
            serial_path.read_text(encoding="utf-8", errors="replace")
            if serial_path.is_file()
            else ""
        )
        return outcome, serial_text

    def _run_local_tap(
        self,
        cell: MatrixCell,
        sample: SampleSpec,
        artifact: BuildArtifact,
        env_cfg: EnvConfig,
        cell_dir: Path,
        opts: RunOptions,
    ) -> tuple[WorkloadOutcome, str]:
        tap_if = env_cfg.local_host_tap_if
        tap_ip = env_cfg.local_host_tap_ip
        if not Path(f"/sys/class/net/{tap_if}").exists():
            if (
                "bench" in cell.suites
                or "stress" in cell.suites
                or "functional" in cell.suites
            ):
                return (
                    WorkloadOutcome(
                        smoke_ok=False,
                        error=f"TAP device {tap_if} not found; create it or use --env host:loopback",
                        raw_log=f"[HOST] missing /sys/class/net/{tap_if}\n",
                    ),
                    "",
                )
            return self._run_local_loopback(artifact, cell_dir)

        serial_path = cell_dir / "serial.log"
        proc: subprocess.Popen[str] | None = None
        try:
            with open(serial_path, "w", encoding="utf-8") as ser_fh:
                proc = subprocess.Popen(
                    [str(artifact.kernel_path), "--tap", tap_if, "--ip", tap_ip],
                    stdin=subprocess.DEVNULL,
                    stdout=ser_fh,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                outcome = run_host_workload(
                    host=tap_ip,
                    port=sample.guest_port,
                    sample=sample,
                    suites=cell.suites,
                    wrk_bin=env_cfg.local_wrk_bin,
                    bench_conns=opts.bench_conns,
                    bench_dur_s=opts.bench_dur_s,
                    bench_threads=opts.bench_threads,
                    bench_paths=opts.bench_paths,
                    wrk_log_dir=cell_dir,
                    ready_timeout_s=15.0,
                    functional_overrides=opts.functional_cfg,
                )
                if (
                    outcome.smoke_ok
                    and "smoke" in cell.suites
                    and "functional" not in cell.suites
                ):
                    tcp_ok, tcp_msg = _check_tcp_echo(tap_ip)
                    udp_ok, udp_msg = _check_udp_echo(tap_ip)
                    outcome.raw_log += f"[TCP_ECHO] ok={tcp_ok} {tcp_msg}\n[UDP_ECHO] ok={udp_ok} {udp_msg}\n"
                    if not tcp_ok or not udp_ok:
                        outcome.smoke_ok = False
                        outcome.error = f"echo check failed ({tcp_msg}; {udp_msg})"
        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()

        serial_text = (
            serial_path.read_text(encoding="utf-8", errors="replace")
            if serial_path.is_file()
            else ""
        )
        return outcome, serial_text

    def _run_remote_tap(
        self,
        cell: MatrixCell,
        sample: SampleSpec,
        artifact: BuildArtifact,
        host_cfg: HostConfig,
        cell_dir: Path,
        opts: RunOptions,
    ) -> tuple[WorkloadOutcome, str]:
        """Sync static build/netkraft_host to remote host (e.g. msi) and run against TAP."""
        ssh_base = [
            "ssh",
            "-o",
            "BatchMode=yes",
            *host_cfg.extra_ssh_args,
            host_cfg.ssh_target,
        ]
        remote_bin_dir = f"{host_cfg.remote_dir}/bins/{artifact.build_hash}"
        remote_run_dir = f"{host_cfg.remote_dir}/runs/{opts.run_id}/{cell.cell_id}"

        subprocess.run(
            [
                *ssh_base,
                f"mkdir -p {shlex.quote(remote_bin_dir)} {shlex.quote(remote_run_dir)}",
            ],
            check=True,
        )
        subprocess.run(
            [
                "rsync",
                "-az",
                str(artifact.kernel_path),
                f"{host_cfg.ssh_target}:{remote_bin_dir}/",
            ],
            check=True,
        )

        remote_bin = f"{remote_bin_dir}/{artifact.kernel_path.name}"
        tap_if = host_cfg.host_tap_if
        tap_ip = host_cfg.host_tap_ip
        do_bench = "1" if ("bench" in cell.suites or "stress" in cell.suites) else "0"
        do_func = "1" if "functional" in cell.suites else "0"
        dur = opts.bench_dur_s * 2 if "stress" in cell.suites else opts.bench_dur_s
        conns = (
            max(opts.bench_conns, 128) if "stress" in cell.suites else opts.bench_conns
        )
        entries = [
            parse_bench_entry(e) for e in (opts.bench_paths or [sample.health_path])
        ]
        bench_json = json.dumps(entries, separators=(",", ":"))
        func_cfg_json = json.dumps(
            asdict(build_functional_config(sample, opts.functional_cfg)),
            separators=(",", ":"),
        )

        remote_script = f"""#!/usr/bin/env bash
set -euo pipefail
RUN_DIR={shlex.quote(remote_run_dir)}
BIN={shlex.quote(remote_bin)}
SERIAL="$RUN_DIR/serial.log"
WRK_LOG="$RUN_DIR/wrk.log"
HOST_PID=""
cleanup() {{
  [ -n "$HOST_PID" ] && kill "$HOST_PID" 2>/dev/null || true
}}
trap cleanup EXIT INT TERM

# A server left over from an interrupted run holds the TAP device and
# the port; a fresh one then dies on open/bind and the cell only shows
# a health timeout. Clear any stale instance attached to this tap.
pkill -f -- "--tap {shlex.quote(tap_if)}" 2>/dev/null || true
sleep 0.5

"$BIN" --tap {shlex.quote(tap_if)} --ip {shlex.quote(tap_ip)} >"$SERIAL" 2>&1 &
HOST_PID=$!

URL="http://{tap_ip}:{sample.guest_port}{sample.health_path}"
READY=0
for i in $(seq 1 30); do
  CODE=$(curl -s -o /dev/null --max-time 2 -w "%{{http_code}}" "$URL" || echo 000)
  if [ "$CODE" = "{sample.health_expect_status}" ]; then READY=1; break; fi
  kill -0 "$HOST_PID" 2>/dev/null || break
  sleep 0.5
done

if [ "$READY" != "1" ]; then
  # Carry the launch failure reason (open/bind errors) into the result.
  SERIAL="$SERIAL" python3 - <<'PY' > "$RUN_DIR/result.json"
import json, os
tail = ""
try:
    tail = open(os.environ["SERIAL"]).read()[-400:]
except OSError:
    pass
print(json.dumps({{"smoke_ok": False,
    "error": "netkraft_host health timeout; serial tail: " + tail}}))
PY
  exit 0
fi

SMOKE_ERR=0
for i in 1 2 3 4 5; do
  CODE=$(curl -s -o /dev/null --max-time 5 -w "%{{http_code}}" "$URL" || echo 000)
  [ "$CODE" = "{sample.health_expect_status}" ] || SMOKE_ERR=$((SMOKE_ERR + 1))
done

: > "$WRK_LOG"
export RUN_DIR="$RUN_DIR"
export WRK_LOG="$WRK_LOG"
export WRK_BIN={shlex.quote(host_cfg.wrk_bin)}
export THREADS={opts.bench_threads}
export CONNS={conns}
export DUR={dur}
export TARGET="http://{shlex.quote(tap_ip)}:{sample.guest_port}"
export SMOKE_ERR="$SMOKE_ERR"
export SERVER_PID="$HOST_PID"
export HEALTH_URL="http://{shlex.quote(tap_ip)}:{sample.guest_port}{sample.health_path}"
export HEALTH_EXPECT="{sample.health_expect_status}"
export EXPECT_BUSY_MIN={opts.min_server_busy_pct}
export BENCH_JSON={shlex.quote(bench_json if do_bench == "1" else "[]")}
python3 - <<'PY' > "$RUN_DIR/result.json"
{remote_bench_script()}
PY
if [ "{do_func}" = "1" ]; then
  python3 "$RUN_DIR/functional.py" --host {shlex.quote(tap_ip)} --port {sample.guest_port} --config-json {shlex.quote(func_cfg_json)} --json > "$RUN_DIR/functional.json" || true
  python3 - "$RUN_DIR/result.json" "$RUN_DIR/functional.json" <<'PY'
import json, sys
res_path, func_path = sys.argv[1], sys.argv[2]
res = json.load(open(res_path))
func = json.load(open(func_path))
res["functional_ok"] = bool(func.get("functional_ok", False))
res["functional"] = list(func.get("checks", []))
if not res["functional_ok"] and not res.get("error"):
    res["error"] = str(func.get("error", "functional checks failed"))
with open(res_path, "w") as fh:
    json.dump(res, fh)
PY
fi
"""
        runner_local = cell_dir / "remote_host_runner.sh"
        runner_local.write_text(remote_script, encoding="utf-8")
        sync_files = [str(runner_local)]
        if do_func == "1":
            sync_files.append(str(FUNCTIONAL_SCRIPT_PATH))
        subprocess.run(
            [
                "rsync",
                "-az",
                *sync_files,
                f"{host_cfg.ssh_target}:{remote_run_dir}/",
            ],
            check=True,
        )
        subprocess.run(
            [*ssh_base, f"mv {shlex.quote(remote_run_dir + '/' + runner_local.name)} {shlex.quote(remote_run_dir + '/run.sh')}"],
            check=True,
        )
        subprocess.run(
            [*ssh_base, f"bash {shlex.quote(remote_run_dir + '/run.sh')}"],
            check=True,
            timeout=opts.timeout_s,
        )
        subprocess.run(
            [
                "rsync",
                "-az",
                f"{host_cfg.ssh_target}:{remote_run_dir}/serial.log",
                f"{host_cfg.ssh_target}:{remote_run_dir}/wrk.log",
                f"{host_cfg.ssh_target}:{remote_run_dir}/result.json",
                f"{cell_dir}/",
            ],
            check=False,
        )

        serial_path = cell_dir / "serial.log"
        wrk_path = cell_dir / "wrk.log"
        res_path = cell_dir / "result.json"
        serial_text = (
            serial_path.read_text(encoding="utf-8", errors="replace")
            if serial_path.is_file()
            else ""
        )
        wrk_text = (
            wrk_path.read_text(encoding="utf-8", errors="replace")
            if wrk_path.is_file()
            else ""
        )

        if res_path.is_file():
            data = json.loads(res_path.read_text(encoding="utf-8"))
            return (
                WorkloadOutcome(
                    smoke_ok=bool(data.get("smoke_ok", False)),
                    req_s=float(data.get("req_s", 0.0)),
                    p50_ms=float(data.get("p50_ms", 0.0)),
                    p99_ms=float(data.get("p99_ms", 0.0)),
                    non2xx=int(data.get("non2xx", 0)),
                    socket_errors=int(data.get("socket_errors", 0)),
                    bench=list(data.get("bench", [])),
                    functional_ok=bool(data.get("functional_ok", True)),
                    functional=list(data.get("functional", [])),
                    error=str(data.get("error", "")),
                    raw_log=wrk_text,
                ),
                serial_text,
            )

        parsed = parse_wrk_output(wrk_text)
        return (
            WorkloadOutcome(
                smoke_ok=False,
                req_s=parsed["req_s"],
                p50_ms=parsed["p50_ms"],
                p99_ms=parsed["p99_ms"],
                non2xx=parsed["non2xx"],
                socket_errors=parsed["socket_errors"],
                error="missing result.json from remote host",
                raw_log=wrk_text,
            ),
            serial_text,
        )

    def gc(
        self, env_cfg: EnvConfig, max_age_minutes: int = 60, dry_run: bool = False
    ) -> list[str]:
        return []
