"""QEMU/KVM driver supporting local execution and remote SSH hosts (e.g. msi).

With HostConfig.bench_from = "local" the bench generator runs on the
nktest machine; the host forward keeps its loopback bind (this Ubuntu
passt build stalls off-loopback client flows) and socat on the host
relays the LAN port. Needs socat on the host in that mode.
"""

from __future__ import annotations

import json
import os
import shlex
import socket
import subprocess
import tempfile
import time
import uuid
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
from . import Driver, RunOptions, generator_bench_cell

# The per-path bench script lives in workloads.py so the Linux
# driver shares it. The alias keeps in-module references valid.
_REMOTE_BENCH_PY = remote_bench_script()


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _find_free_port6() -> int:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
        sock.bind(("::1", 0))
        return int(sock.getsockname()[1])


def _build_passt_cmd(
    passt_sock: Path | str,
    host_port: int,
    guest_port: int,
    host_port6: int | None = None,
) -> list[str]:
    cmd = [
        "passt",
        "-1",
        "-f",
        "-q",
        "-s",
        str(passt_sock),
        "-m",
        "1500",
        "-a",
        "10.0.2.15",
        "-n",
        "24",
        "-g",
        "10.0.2.2",
        "-a",
        "fd00::15",
        "-g",
        "fd00::2",
        "-t",
        f"127.0.0.1/{host_port}:{guest_port}",
    ]
    if host_port6 is not None:
        cmd.extend(["-t", f"::1/{host_port6}:{guest_port}"])
    return cmd


def _build_qemu_cmd(
    kernel_path: str,
    initrd_path: str | None,
    sample: SampleSpec,
    cell: MatrixCell,
    accel: str,
    netdev_arg: str,
    mac: str,
) -> list[str]:
    cmd = ["qemu-system-x86_64"]
    if accel == "kvm":
        cmd.extend(["-machine", "pc,accel=kvm", "-cpu", "host"])
    else:
        cmd.extend(["-cpu", "qemu64,+pdpe1gb,+rdrand,+rdseed"])
    cmd.extend(
        ["-smp", str(cell.vcpus), "-m", str(sample.mem_mb), "-kernel", kernel_path]
    )
    if initrd_path:
        cmd.extend(["-initrd", initrd_path])
    if sample.app_args:
        cmd.extend(["-append", sample.app_args])
    cmd.extend(["-netdev", netdev_arg])

    dev = f"virtio-net-pci,netdev=net0,mac={mac}"
    if cell.queues > 1:
        vectors = 2 * cell.queues + 2
        dev += f",mq=on,vectors={vectors}"
    cmd.extend(["-device", dev, "-nographic", "-no-reboot"])
    return cmd


class QemuDriver(Driver):
    """Runs locally built unikernels on local QEMU or a remote SSH host like msi."""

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
            return self._run_remote(
                cell, sample, artifact, host_cfg, env_cfg, cell_dir, opts
            )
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
        accel = "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg"
        passt_proc: subprocess.Popen[str] | None = None
        # Keep the socket path short: bind(2) truncates sun_path at ~108
        # chars and a cell_dir socket path easily exceeds that, so passt
        # fails to bind. /tmp keeps it well below the limit.
        passt_sock = (
            Path(tempfile.gettempdir())
            / f"nktest-passt-{os.getpid()}-{uuid.uuid4().hex[:8]}.sock"
        )
        qemu_proc: subprocess.Popen[str] | None = None
        serial_path = cell_dir / "serial.log"

        try:
            ipv6_host = ""
            ipv6_port = 0
            if cell.queues > 1:
                netdev_arg = (
                    f"tap,id=net0,ifname={env_cfg.local_tap_if},"
                    f"script=no,downscript=no,queues={cell.queues}"
                )
                target_host = env_cfg.local_tap_guest_ip
                target_port = sample.guest_port
                mac = env_cfg.local_tap_mac
            elif sample.net_mode == "passt":
                host_port = _find_free_port()
                host_port6: int | None = None
                if "ipv6" in sample.bench_protos:
                    host_port6 = _find_free_port6()
                    ipv6_host = "::1"
                    ipv6_port = host_port6
                if passt_sock.exists():
                    passt_sock.unlink()
                passt_log = cell_dir / "passt.log"
                with open(passt_log, "wb") as passt_fh:
                    passt_proc = subprocess.Popen(
                        _build_passt_cmd(
                            passt_sock,
                            host_port,
                            sample.guest_port,
                            host_port6=host_port6,
                        ),
                        stdout=subprocess.DEVNULL,
                        stderr=passt_fh,
                        text=True,
                    )
                for _ in range(50):
                    if passt_sock.exists():
                        break
                    time.sleep(0.05)
                if not passt_sock.exists():
                    detail = ""
                    if passt_log.is_file():
                        detail = passt_log.read_text(
                            encoding="utf-8", errors="replace"
                        ).strip()[-300:]
                    raise RuntimeError(
                        f"passt failed to create socket {passt_sock}: {detail}"
                    )
                netdev_arg = (
                    f"stream,id=net0,server=off,addr.type=unix,addr.path={passt_sock}"
                )
                target_host = "127.0.0.1"
                target_port = host_port
                mac = "52:54:00:12:34:56"
            else:
                host_port = _find_free_port()
                netdev_arg = f"user,id=net0,hostfwd=tcp:127.0.0.1:{host_port}-:{sample.guest_port}"
                target_host = "127.0.0.1"
                target_port = host_port
                mac = "52:54:00:12:34:56"

            cmd = _build_qemu_cmd(
                str(artifact.kernel_path),
                str(artifact.initrd_path) if artifact.initrd_path else None,
                sample,
                cell,
                accel,
                netdev_arg,
                mac,
            )
            with open(serial_path, "w", encoding="utf-8") as ser_fh:
                qemu_proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=ser_fh,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                outcome = run_host_workload(
                    host=target_host,
                    port=target_port,
                    sample=sample,
                    suites=cell.suites,
                    wrk_bin=env_cfg.local_wrk_bin,
                    bench_conns=opts.bench_conns,
                    bench_dur_s=opts.bench_dur_s,
                    bench_threads=opts.bench_threads,
                    bench_paths=opts.bench_paths,
                    wrk_log_dir=cell_dir,
                    ipv6_host=ipv6_host,
                    ipv6_port=ipv6_port,
                    functional_overrides=opts.functional_cfg,
                )
        finally:
            if qemu_proc is not None and qemu_proc.poll() is None:
                qemu_proc.terminate()
                try:
                    qemu_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    qemu_proc.kill()
            if passt_proc is not None and passt_proc.poll() is None:
                passt_proc.terminate()
                try:
                    passt_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    passt_proc.kill()
            if passt_sock.exists():
                passt_sock.unlink()

        serial_text = (
            serial_path.read_text(encoding="utf-8", errors="replace")
            if serial_path.is_file()
            else ""
        )
        return outcome, serial_text

    def _run_remote(
        self,
        cell: MatrixCell,
        sample: SampleSpec,
        artifact: BuildArtifact,
        host_cfg: HostConfig,
        env_cfg: EnvConfig,
        cell_dir: Path,
        opts: RunOptions,
    ) -> tuple[WorkloadOutcome, str]:
        """Sync locally built kernel/initrd to remote host (e.g. msi) and run QEMU there."""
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

        sync_files = [str(artifact.kernel_path)]
        remote_kernel = f"{remote_bin_dir}/{artifact.kernel_path.name}"
        remote_initrd = ""
        if artifact.initrd_path is not None:
            sync_files.append(str(artifact.initrd_path))
            remote_initrd = f"{remote_bin_dir}/{artifact.initrd_path.name}"

        rsync_cmd = [
            "rsync",
            "-az",
            *sync_files,
            f"{host_cfg.ssh_target}:{remote_bin_dir}/",
        ]
        subprocess.run(rsync_cmd, check=True)

        do_bench = "1" if ("bench" in cell.suites or "stress" in cell.suites) else "0"
        do_func = "1" if "functional" in cell.suites else "0"
        want_ipv6 = "1" if "ipv6" in sample.bench_protos else "0"
        dur = opts.bench_dur_s * 2 if "stress" in cell.suites else opts.bench_dur_s
        conns = (
            max(opts.bench_conns, 128) if "stress" in cell.suites else opts.bench_conns
        )
        vectors = 2 * cell.queues + 2
        bench_entries = [
            parse_bench_entry(e) for e in (opts.bench_paths or [sample.health_path])
        ]
        bench_json = json.dumps(bench_entries)
        func_cfg_json = json.dumps(
            asdict(build_functional_config(sample, opts.functional_cfg)),
            separators=(",", ":"),
        )

        # bench_from = "local": wrk runs on the nktest machine, so the
        # forward binds the host address the generator can reach.
        bench_local = host_cfg.bench_from == "local"
        if bench_local and cell.queues > 1:
            raise RuntimeError(
                f"bench_from=local supports only the single-queue "
                f"passt/user path; cell {cell.cell_id} has "
                f"{cell.queues} queues (the TAP network is host-local)"
            )
        bind = host_cfg.bench_bind if bench_local else "127.0.0.1"
        dial = host_cfg.bench_dial or host_cfg.bench_bind

        remote_script = f"""#!/usr/bin/env bash
set -euo pipefail
RUN_DIR={shlex.quote(remote_run_dir)}
KERNEL={shlex.quote(remote_kernel)}
INITRD={shlex.quote(remote_initrd)}
SERIAL="$RUN_DIR/serial.log"
WRK_LOG="$RUN_DIR/wrk.log"
PASST_SOCK="$RUN_DIR/passt.sock"
QEMU_PID=""
PASST_PID=""
SOCAT_PID=""
cleanup() {{
  [ -n "$QEMU_PID" ] && kill "$QEMU_PID" 2>/dev/null || true
  [ -n "$PASST_PID" ] && kill "$PASST_PID" 2>/dev/null || true
  [ -n "$SOCAT_PID" ] && kill "$SOCAT_PID" 2>/dev/null || true
  rm -f "$PASST_SOCK"
}}
trap cleanup EXIT INT TERM

if [ "{cell.queues}" -gt 1 ]; then
  NETDEV="tap,id=net0,ifname={host_cfg.tap_if},script=no,downscript=no,queues={cell.queues}"
  DEV="virtio-net-pci,netdev=net0,mac={host_cfg.tap_mac},mq=on,vectors={vectors}"
  TARGET_HOST={shlex.quote(host_cfg.tap_guest_ip)}
  TARGET_PORT={sample.guest_port}
  HOST_PORT6=""
else
  HOST_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
  EXT_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("{bind}",0)); print(s.getsockname()[1]); s.close()')
  HOST_PORT6=""
  if [ "{want_ipv6}" = "1" ]; then
    HOST_PORT6=$(python3 -c 'import socket; s=socket.socket(socket.AF_INET6); s.bind(("::1",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null || echo "")
  fi
  if [ "{sample.net_mode}" = "passt" ] && command -v passt >/dev/null 2>&1; then
    # passt stays loopback-bound: this build stalls flows whose client
    # source is off-loopback. LAN reach comes from socat instead, so
    # passt only ever sees loopback clients.
    PASST_FWD=(-t "127.0.0.1/${{HOST_PORT}}:{sample.guest_port}")
    [ -n "$HOST_PORT6" ] && PASST_FWD+=(-t "::1/${{HOST_PORT6}}:{sample.guest_port}")
    passt -1 -f -q -s "$PASST_SOCK" -m 1500 -a 10.0.2.15 -n 24 -g 10.0.2.2 -a fd00::15 -g fd00::2 "${{PASST_FWD[@]}}" >/dev/null 2>&1 &
    PASST_PID=$!
    for _ in $(seq 1 50); do [ -S "$PASST_SOCK" ] && break; sleep 0.05; done
    NETDEV="stream,id=net0,server=off,addr.type=unix,addr.path=$PASST_SOCK"
  else
    NETDEV="user,id=net0,hostfwd=tcp:127.0.0.1:${{HOST_PORT}}-:{sample.guest_port}"
  fi
  DEV="virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56"
  if [ "{int(bench_local)}" = "1" ]; then
    if ! command -v socat >/dev/null 2>&1; then
      echo '{{"smoke_ok": false, "error": "bench_from=local needs socat on the host"}}' > "$RUN_DIR/result.json"
      exit 0
    fi
    socat "TCP-LISTEN:${{EXT_PORT}},fork,reuseaddr,bind={bind},backlog=4096" \\
      "TCP:127.0.0.1:${{HOST_PORT}}" >/dev/null 2>&1 &
    SOCAT_PID=$!
    TARGET_HOST="{bind}"
    TARGET_PORT="$EXT_PORT"
  else
    TARGET_HOST="127.0.0.1"
    TARGET_PORT="$HOST_PORT"
  fi
fi

MACHINE_FLAGS="-cpu qemu64,+pdpe1gb,+rdrand,+rdseed"
if [ "{host_cfg.accel}" = "kvm" ] && [ -w /dev/kvm ]; then
  MACHINE_FLAGS="-machine pc,accel=kvm -cpu host"
fi

INITRD_ARGS=()
[ -n "$INITRD" ] && INITRD_ARGS=(-initrd "$INITRD")
APPEND_ARGS=()
[ -n {shlex.quote(sample.app_args)} ] && APPEND_ARGS=(-append {shlex.quote(sample.app_args)})

# shellcheck disable=SC2086
qemu-system-x86_64 $MACHINE_FLAGS -smp {cell.vcpus} -m {sample.mem_mb} \
  -kernel "$KERNEL" "${{INITRD_ARGS[@]}}" "${{APPEND_ARGS[@]}}" \
  -netdev "$NETDEV" -device "$DEV" -nographic -no-reboot >"$SERIAL" 2>&1 &
QEMU_PID=$!

URL="http://${{TARGET_HOST}}:${{TARGET_PORT}}{sample.health_path}"
READY=0
for i in $(seq 1 90); do
  CODE=$(curl -s -o /dev/null --max-time 2 -w "%{{http_code}}" "$URL" || echo 000)
  if [ "$CODE" = "{sample.health_expect_status}" ]; then READY=1; break; fi
  sleep 0.5
done

if [ "$READY" != "1" ]; then
  echo '{{"smoke_ok": false, "error": "boot/health timeout"}}' > "$RUN_DIR/result.json"
  exit 0
fi

if [ "{int(bench_local)}" = "1" ]; then
  # The generator runs on the nktest machine: leave the VM running,
  # report the forward port and the qemu pid, clean up over ssh.
  echo "$QEMU_PID $PASST_PID $SOCAT_PID" > "$RUN_DIR/server.pid"
  trap - EXIT INT TERM
  echo "NKTEST_SERVER_UP ${{TARGET_PORT}} ${{QEMU_PID}}"
  exit 0
fi

SMOKE_ERR=0
for i in 1 2 3 4 5; do
  CODE=$(curl -s -o /dev/null --max-time 5 -w "%{{http_code}}" "$URL" || echo 000)
  [ "$CODE" = "{sample.health_expect_status}" ] || SMOKE_ERR=$((SMOKE_ERR + 1))
done

: > "$WRK_LOG"
BENCH_JSON={shlex.quote(bench_json)}
if [ "{do_bench}" != "1" ]; then BENCH_JSON='[]'; fi
BENCH_JSON="$BENCH_JSON" WRK_BIN={shlex.quote(host_cfg.wrk_bin)} THREADS={opts.bench_threads} CONNS={conns} DUR={dur} TARGET="http://${{TARGET_HOST}}:${{TARGET_PORT}}" WRK_LOG="$WRK_LOG" RUN_DIR="$RUN_DIR" SMOKE_ERR="${{SMOKE_ERR:-1}}" SERVER_PID="$QEMU_PID" HEALTH_URL="$URL" HEALTH_EXPECT="{sample.health_expect_status}" EXPECT_BUSY_MIN={opts.min_server_busy_pct} python3 - <<'PY' > "$RUN_DIR/result.json"
{_REMOTE_BENCH_PY}
PY
if [ "{do_func}" = "1" ]; then
  FUNC_ARGS=(--host "$TARGET_HOST" --port "$TARGET_PORT" --config-json {shlex.quote(func_cfg_json)} --json)
  [ -n "$HOST_PORT6" ] && FUNC_ARGS+=(--ipv6-host "::1" --ipv6-port "$HOST_PORT6")
  python3 "$RUN_DIR/functional.py" "${{FUNC_ARGS[@]}}" > "$RUN_DIR/functional.json" || true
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
        runner_local = cell_dir / "remote_runner.sh"
        runner_local.write_text(remote_script, encoding="utf-8")
        sync_runner = [str(runner_local)]
        if do_func == "1" and not bench_local:
            sync_runner.append(str(FUNCTIONAL_SCRIPT_PATH))
        subprocess.run(
            [
                "rsync",
                "-az",
                *sync_runner,
                f"{host_cfg.ssh_target}:{remote_run_dir}/",
            ],
            check=True,
        )
        subprocess.run(
            [*ssh_base, f"mv {shlex.quote(remote_run_dir + '/' + runner_local.name)} {shlex.quote(remote_run_dir + '/run.sh')}"],
            check=True,
        )
        run = subprocess.run(
            [*ssh_base, f"bash {shlex.quote(remote_run_dir + '/run.sh')}"],
            capture_output=True,
            text=True,
            check=True,
            timeout=opts.timeout_s,
        )
        if bench_local:
            generator_bench_cell(
                cell=cell,
                sample=sample,
                env_cfg=env_cfg,
                cell_dir=cell_dir,
                ssh_base=ssh_base,
                server_up=run.stdout,
                entries=bench_entries,
                do_bench=do_bench == "1",
                conns=conns,
                dur=dur,
                dial=dial,
                opts=opts,
            )
            subprocess.run(
                [
                    *ssh_base,
                    f"kill $(cat {shlex.quote(remote_run_dir + '/server.pid')}) 2>/dev/null || true",
                ],
                check=False,
            )
            # serial.log holds the guest's final lines only after the
            # VM is gone; the bench artifacts are already local.
            subprocess.run(
                [
                    "rsync",
                    "-az",
                    f"{host_cfg.ssh_target}:{remote_run_dir}/serial.log",
                    f"{cell_dir}/",
                ],
                check=False,
            )
        else:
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
            outcome = WorkloadOutcome(
                smoke_ok=bool(data.get("smoke_ok", False)),
                req_s=float(data.get("req_s", 0.0)),
                p50_ms=float(data.get("p50_ms", 0.0)),
                p99_ms=float(data.get("p99_ms", 0.0)),
                non2xx=int(data.get("non2xx", 0)),
                socket_errors=int(data.get("socket_errors", 0)),
                error=str(data.get("error", "")),
                raw_log=wrk_text,
                bench=list(data.get("bench", [])),
                functional_ok=bool(data.get("functional_ok", True)),
                functional=list(data.get("functional", [])),
            )
        else:
            parsed = parse_wrk_output(wrk_text)
            outcome = WorkloadOutcome(
                smoke_ok=False,
                req_s=parsed["req_s"],
                p50_ms=parsed["p50_ms"],
                p99_ms=parsed["p99_ms"],
                non2xx=parsed["non2xx"],
                socket_errors=parsed["socket_errors"],
                error="missing result.json from remote host",
                raw_log=wrk_text,
            )
        return outcome, serial_text

    def gc(
        self, env_cfg: EnvConfig, max_age_minutes: int = 60, dry_run: bool = False
    ) -> list[str]:
        actions: list[str] = []
        for host_name, hcfg in env_cfg.hosts.items():
            cmd = f"find {shlex.quote(hcfg.remote_dir)}/runs -mindepth 1 -maxdepth 1 -mmin +{max_age_minutes} -exec rm -rf {{}} +"
            if dry_run:
                actions.append(f"[dry-run] qemu:{host_name}: {cmd}")
            else:
                subprocess.run(
                    [
                        "ssh",
                        "-o",
                        "BatchMode=yes",
                        *hcfg.extra_ssh_args,
                        hcfg.ssh_target,
                        cmd,
                    ],
                    check=False,
                )
                actions.append(
                    f"qemu:{host_name}: pruned runs older than {max_age_minutes}m"
                )
        return actions
