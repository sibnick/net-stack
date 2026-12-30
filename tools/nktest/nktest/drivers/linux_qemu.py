"""Linux-in-QEMU driver: a real Linux guest for the stack matrix.

[Ticket b726e4f015] Boots a stock Linux kernel image on the remote
QEMU host with a tiny initramfs (static init + statically linked app)
and the same netdev path the unikernel cells use: passt with a
127.0.0.1 forward for one queue, multi-queue TAP beyond that. Guest
topology matches the unikernel cells: same -smp, same virtio-net-pci,
same wrk on the hypervisor host.

Prerequisites on the host: a kernel image readable by the runner user
(HostConfig.linux_kernel; /boot images are often root-only, copy one),
QEMU, and python3. The initramfs comes from the sample's host build:
workdir/build-host-nktest-<variant>/initramfs-linux.cpio.

Variant nk-guest (samples/micro-httpd) swaps the initramfs for one
that runs NetKraft as a userspace stack inside this Linux guest:
netkraft_host --dev eth0 claims the virtio NIC over AF_PACKET, and
the device's checksum and TSO features are negotiated off because a
packet socket sees frames before the kernel completes offload.

HostConfig.bench_from = "local" runs wrk on the nktest machine
against host_cfg.bench_bind instead of on the QEMU host. The QEMU
forward stays loopback-bound (this passt build stalls off-loopback
client flows) and socat on the host relays the LAN port to it, so
the host needs socat in that mode.
"""

from __future__ import annotations

import json
import shlex
import subprocess
from pathlib import Path

from ..builder import BuildArtifact
from ..config import EnvConfig, HostConfig, SampleSpec
from ..planner import MatrixCell
from ..workloads import (
    WorkloadOutcome,
    parse_bench_entry,
    remote_bench_script,
)
from . import Driver, RunOptions, generator_bench_cell


class LinuxQemuDriver(Driver):
    """Runs the app inside a Linux guest VM on a remote QEMU host."""

    def execute_cell(
        self,
        cell: MatrixCell,
        sample: SampleSpec,
        artifact: BuildArtifact,
        env_cfg: EnvConfig,
        cell_dir: Path,
        opts: RunOptions,
    ) -> tuple[WorkloadOutcome, str]:
        if not cell.host_alias:
            raise RuntimeError(
                "linux-qemu needs a host: use env linux-qemu:<host> "
                "(the Linux guest runs under QEMU on that host)"
            )
        if artifact.initrd_path is None or not Path(artifact.initrd_path).is_file():
            raise RuntimeError(
                f"artifact {artifact.build_hash[:10]} has no initramfs-linux.cpio; "
                "build the linux-gcc variant of a sample whose Makefile "
                "produces one (samples/micro-httpd does)"
            )
        host_cfg = env_cfg.hosts.get(cell.host_alias) or HostConfig(
            name=cell.host_alias, ssh_target=cell.host_alias
        )
        return self._run_remote(
            cell, sample, artifact, host_cfg, env_cfg, cell_dir, opts
        )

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
        ssh_base = [
            "ssh",
            "-o",
            "BatchMode=yes",
            *host_cfg.extra_ssh_args,
            host_cfg.ssh_target,
        ]
        remote_bin_dir = f"{host_cfg.remote_dir}/bins/{artifact.build_hash}"
        remote_run_dir = f"{host_cfg.remote_dir}/runs/{opts.run_id}/{cell.cell_id}"
        kernel = host_cfg.linux_kernel or "/boot/vmlinuz"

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
                str(artifact.initrd_path),
                f"{host_cfg.ssh_target}:{remote_bin_dir}/",
            ],
            check=True,
        )
        remote_initrd = f"{remote_bin_dir}/{Path(artifact.initrd_path).name}"

        do_bench = "1" if ("bench" in cell.suites or "stress" in cell.suites) else "0"
        dur = opts.bench_dur_s * 2 if "stress" in cell.suites else opts.bench_dur_s
        conns = (
            max(opts.bench_conns, 128) if "stress" in cell.suites else opts.bench_conns
        )
        vectors = 2 * cell.queues + 2
        entries = [
            parse_bench_entry(e) for e in (opts.bench_paths or [sample.health_path])
        ]
        bench_json = json.dumps(entries, separators=(",", ":"))

        # In-guest NetKraft reads frames off a raw socket before the
        # kernel completes checksum offload, so the virtio device must
        # not advertise the offloads it would otherwise negotiate.
        offload_off = (
            ",guest_csum=off,guest_tso4=off,guest_tso6=off,guest_ecn=off"
            if cell.variant == "nk-guest"
            else ""
        )
        bench_local = host_cfg.bench_from == "local"
        if bench_local and cell.queues > 1:
            raise RuntimeError(
                f"bench_from=local supports only the single-queue "
                f"passt/user path; cell {cell.cell_id} has "
                f"{cell.queues} queues (the TAP network is host-local)"
            )
        bind = host_cfg.bench_bind if bench_local else "127.0.0.1"
        dial = host_cfg.bench_dial or host_cfg.bench_bind

        # The netdev block mirrors qemu.py's remote runner exactly so the
        # Linux guest sees the same NIC path as the unikernel cells.
        remote_script = f"""#!/usr/bin/env bash
set -euo pipefail
RUN_DIR={shlex.quote(remote_run_dir)}
INITRD={shlex.quote(remote_initrd)}
KERNEL={shlex.quote(kernel)}
SERIAL="$RUN_DIR/serial.log"
WRK_LOG="$RUN_DIR/wrk.log"
QEMU_PID=""
PASST_PID=""
SOCAT_PID=""
cleanup() {{
  [ -n "$QEMU_PID" ] && kill "$QEMU_PID" 2>/dev/null || true
  [ -n "$PASST_PID" ] && kill "$PASST_PID" 2>/dev/null || true
  [ -n "$SOCAT_PID" ] && kill "$SOCAT_PID" 2>/dev/null || true
  rm -f "$RUN_DIR/passt.sock"
}}
trap cleanup EXIT INT TERM

if [ "{cell.queues}" -gt 1 ]; then
  NETDEV="tap,id=net0,ifname={host_cfg.tap_if},script=no,downscript=no,queues={cell.queues}"
  DEV="virtio-net-pci,netdev=net0,mac={host_cfg.tap_mac},mq=on,vectors={vectors}{offload_off}"
  GUEST_IP={shlex.quote(host_cfg.tap_guest_ip)}
  GUEST_GW={shlex.quote(host_cfg.tap_host_ip)}
  TARGET_HOST="$GUEST_IP"
  TARGET_PORT={sample.guest_port}
else
  HOST_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
  EXT_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("{bind}",0)); print(s.getsockname()[1]); s.close()')
  GUEST_IP="10.0.2.15"
  GUEST_GW="10.0.2.2"
  if [ "{sample.net_mode}" = "passt" ] && command -v passt >/dev/null 2>&1; then
    # passt stays loopback-bound: this build stalls flows whose client
    # source is off-loopback. LAN reach comes from socat instead, so
    # passt only ever sees loopback clients.
    passt -1 -f -q -s "$RUN_DIR/passt.sock" -m 1500 -a 10.0.2.15 -n 24 -g 10.0.2.2 \\
      -t "127.0.0.1/${{HOST_PORT}}:{sample.guest_port}" >/dev/null 2>&1 &
    PASST_PID=$!
    for _ in $(seq 1 50); do [ -S "$RUN_DIR/passt.sock" ] && break; sleep 0.05; done
    NETDEV="stream,id=net0,server=off,addr.type=unix,addr.path=$RUN_DIR/passt.sock"
  else
    NETDEV="user,id=net0,hostfwd=tcp:127.0.0.1:${{HOST_PORT}}-:{sample.guest_port}"
  fi
  DEV="virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56{offload_off}"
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

APPEND="console=ttyS0 nk_ip=$GUEST_IP nk_mask=255.255.255.0 nk_gw=$GUEST_GW nk_port={sample.guest_port}"
# shellcheck disable=SC2086
qemu-system-x86_64 $MACHINE_FLAGS -smp {cell.vcpus} -m {max(sample.mem_mb, 512)} \\
  -kernel "$KERNEL" -initrd "$INITRD" -append "$APPEND" \\
  -netdev "$NETDEV" -device "$DEV" -nographic -no-reboot >"$SERIAL" 2>&1 &
QEMU_PID=$!

URL="http://$TARGET_HOST:$TARGET_PORT{sample.health_path}"
READY=0
for i in $(seq 1 60); do
  CODE=$(curl -s -o /dev/null --max-time 2 -w "%{{http_code}}" "$URL" || echo 000)
  if [ "$CODE" = "{sample.health_expect_status}" ]; then READY=1; break; fi
  kill -0 "$QEMU_PID" 2>/dev/null || break
  sleep 0.5
done
if [ "$READY" != "1" ]; then
  echo '{{"smoke_ok": false, "error": "linux guest health timeout"}}' > "$RUN_DIR/result.json"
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
export RUN_DIR="$RUN_DIR"
export WRK_LOG="$WRK_LOG"
export WRK_BIN={shlex.quote(host_cfg.wrk_bin)}
export THREADS={opts.bench_threads}
export CONNS={conns}
export DUR={dur}
export TARGET="http://$TARGET_HOST:$TARGET_PORT"
export SMOKE_ERR="$SMOKE_ERR"
export SERVER_PID="$QEMU_PID"
export HEALTH_URL="$URL"
export HEALTH_EXPECT="{sample.health_expect_status}"
export EXPECT_BUSY_MIN={opts.min_server_busy_pct}
export BENCH_JSON={shlex.quote(bench_json if do_bench == "1" else "[]")}
python3 - <<'PY' > "$RUN_DIR/result.json"
{remote_bench_script()}
PY
"""
        runner_local = cell_dir / "remote_linux_qemu_runner.sh"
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
        run = subprocess.run(
            [*ssh_base, f"bash {shlex.quote(remote_run_dir + '/run.sh')}"],
            capture_output=True,
            text=True,
            check=True,
            timeout=opts.timeout_s,
        )
        if bench_local:
            self._generator_bench(
                cell=cell,
                sample=sample,
                env_cfg=env_cfg,
                cell_dir=cell_dir,
                ssh_base=ssh_base,
                stdout=run.stdout,
                entries=entries,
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
                error="missing result.json from remote linux-qemu host",
                raw_log=wrk_text,
            ),
            serial_text,
        )

    def _generator_bench(
        self,
        *,
        cell: MatrixCell,
        sample: SampleSpec,
        env_cfg: EnvConfig,
        cell_dir: Path,
        ssh_base: list[str],
        stdout: str,
        entries: list[dict[str, str]],
        do_bench: bool,
        conns: int,
        dur: int,
        dial: str,
        opts: RunOptions,
    ) -> None:
        generator_bench_cell(
            cell=cell,
            sample=sample,
            env_cfg=env_cfg,
            cell_dir=cell_dir,
            ssh_base=ssh_base,
            server_up=stdout,
            entries=entries,
            do_bench=do_bench,
            conns=conns,
            dur=dur,
            dial=dial,
            opts=opts,
        )

    def gc(
        self, env_cfg: EnvConfig, max_age_minutes: int = 60, dry_run: bool = False
    ) -> list[str]:
        return []
