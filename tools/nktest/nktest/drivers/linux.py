"""Native Linux driver: run the host-compiled app binary on a real kernel.

This is the baseline side of the stack matrix [Ticket b726e4f015]. The
same app source builds with plain gcc (`make host`) and runs directly
on Linux. On a remote host like msi the binary listens on loopback and
wrk hits it from the same machine, so the client load matches the
unikernel cells, which wrk also runs on msi.
"""

from __future__ import annotations

import json
import shlex
import subprocess
import time
from pathlib import Path

from ..builder import BuildArtifact
from ..config import EnvConfig, HostConfig, SampleSpec
from ..planner import MatrixCell
from ..workloads import (
    WorkloadOutcome,
    parse_bench_entry,
    remote_bench_script,
    run_host_workload,
)
from . import Driver, RunOptions


class LinuxDriver(Driver):
    """Runs the gcc-built app binary natively, locally or on a remote host."""

    def execute_cell(
        self,
        cell: MatrixCell,
        sample: SampleSpec,
        artifact: BuildArtifact,
        env_cfg: EnvConfig,
        cell_dir: Path,
        opts: RunOptions,
    ) -> tuple[WorkloadOutcome, str]:
        if cell.host_alias:
            host_cfg = env_cfg.hosts.get(cell.host_alias) or HostConfig(
                name=cell.host_alias, ssh_target=cell.host_alias
            )
            return self._run_remote(cell, sample, artifact, host_cfg, cell_dir, opts)
        return self._run_local(cell, sample, artifact, env_cfg, cell_dir, opts)

    def _run_local(
        self,
        cell: MatrixCell,
        sample: SampleSpec,
        artifact: BuildArtifact,
        env_cfg: EnvConfig,
        cell_dir: Path,
        opts: RunOptions,
    ) -> tuple[WorkloadOutcome, str]:
        serial_path = cell_dir / "serial.log"
        proc: subprocess.Popen[str] | None = None
        try:
            with open(serial_path, "w", encoding="utf-8") as ser_fh:
                proc = subprocess.Popen(
                    [str(artifact.kernel_path), "0"],
                    stdin=subprocess.DEVNULL,
                    stdout=ser_fh,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                time.sleep(0.5)
                port = _read_serving_port(ser_fh.name)
                if port <= 0:
                    return (
                        WorkloadOutcome(
                            smoke_ok=False,
                            error="app did not report a listening port",
                        ),
                        serial_path.read_text(encoding="utf-8", errors="replace"),
                    )
                outcome = run_host_workload(
                    host="127.0.0.1",
                    port=port,
                    sample=sample,
                    suites=cell.suites,
                    wrk_bin=env_cfg.local_wrk_bin,
                    bench_conns=opts.bench_conns,
                    bench_dur_s=opts.bench_dur_s,
                    bench_threads=opts.bench_threads,
                    bench_paths=opts.bench_paths,
                    wrk_log_dir=cell_dir,
                    functional_overrides=opts.functional_cfg,
                )
        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
        serial_text = serial_path.read_text(encoding="utf-8", errors="replace")
        return outcome, serial_text

    def _run_remote(
        self,
        cell: MatrixCell,
        sample: SampleSpec,
        artifact: BuildArtifact,
        host_cfg: HostConfig,
        cell_dir: Path,
        opts: RunOptions,
    ) -> tuple[WorkloadOutcome, str]:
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
        do_bench = "1" if ("bench" in cell.suites or "stress" in cell.suites) else "0"
        dur = opts.bench_dur_s * 2 if "stress" in cell.suites else opts.bench_dur_s
        conns = (
            max(opts.bench_conns, 128) if "stress" in cell.suites else opts.bench_conns
        )
        entries = [
            parse_bench_entry(e) for e in (opts.bench_paths or [sample.health_path])
        ]
        bench_json = json.dumps(entries, separators=(",", ":"))

        remote_script = f"""#!/usr/bin/env bash
set -euo pipefail
RUN_DIR={shlex.quote(remote_run_dir)}
BIN={shlex.quote(remote_bin)}
SERIAL="$RUN_DIR/serial.log"
WRK_LOG="$RUN_DIR/wrk.log"
APP_PID=""
cleanup() {{
  [ -n "$APP_PID" ] && kill "$APP_PID" 2>/dev/null || true
}}
trap cleanup EXIT INT TERM

# Port 0 asks the app to bind an ephemeral loopback port and print it.
"$BIN" 0 >"$SERIAL" 2>&1 &
APP_PID=$!

PORT=0
for i in $(seq 1 40); do
  PORT=$(sed -n 's/.*serving on :\\([0-9]*\\).*/\\1/p' "$SERIAL" | head -1)
  [ -n "$PORT" ] && break
  sleep 0.25
done
if [ -z "$PORT" ] || [ "$PORT" = "0" ]; then
  echo '{{"smoke_ok": false, "error": "app did not report a listening port"}}' > "$RUN_DIR/result.json"
  exit 0
fi

URL="http://127.0.0.1:$PORT{sample.health_path}"
READY=0
for i in $(seq 1 40); do
  CODE=$(curl -s -o /dev/null --max-time 2 -w "%{{http_code}}" "$URL" || echo 000)
  if [ "$CODE" = "{sample.health_expect_status}" ]; then READY=1; break; fi
  sleep 0.25
done
if [ "$READY" != "1" ]; then
  echo '{{"smoke_ok": false, "error": "linux app health timeout"}}' > "$RUN_DIR/result.json"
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
export TARGET="http://127.0.0.1:$PORT"
export SMOKE_ERR="$SMOKE_ERR"
# With no bench suite the script still assembles result.json, with
# zero metrics and smoke_ok from the curl loop.
export BENCH_JSON={shlex.quote(bench_json if do_bench == "1" else "[]")}
python3 - <<'PY' > "$RUN_DIR/result.json"
{remote_bench_script()}
PY
"""
        runner_local = cell_dir / "remote_linux_runner.sh"
        runner_local.write_text(remote_script, encoding="utf-8")
        subprocess.run(
            [
                "rsync",
                "-az",
                str(runner_local),
                f"{host_cfg.ssh_target}:{remote_run_dir}/run.sh",
            ],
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
                    error=str(data.get("error", "")),
                    raw_log=wrk_text,
                ),
                serial_text,
            )

        return (
            WorkloadOutcome(
                smoke_ok=False,
                error="missing result.json from remote linux host",
                raw_log=wrk_text,
            ),
            serial_text,
        )

    def gc(
        self, env_cfg: EnvConfig, max_age_minutes: int = 60, dry_run: bool = False
    ) -> list[str]:
        return []


def _read_serving_port(serial_path: str) -> int:
    """Parse 'serving on :PORT' from the app log line the driver wrote."""
    try:
        with open(serial_path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                marker = "serving on :"
                idx = line.find(marker)
                if idx < 0:
                    continue
                digits = ""
                for ch in line[idx + len(marker) :]:
                    if ch.isdigit():
                        digits += ch
                    else:
                        break
                if digits and int(digits) > 0:
                    return int(digits)
    except OSError:
        pass
    return -1
