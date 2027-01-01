"""Linux host AF_XDP driver (multi-queue veth and direct Ethernet NIC)."""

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
    parse_wrk_output,
    remote_bench_script,
)
from . import Driver, RunOptions, generator_bench_cell


def _split_alias(alias: str | None) -> tuple[str, str]:
    if not alias:
        return "", ""
    parts = alias.split(":", 1)
    return parts[0], (parts[1] if len(parts) == 2 else "")


def _parse_result_files(
    cell_dir: Path, missing_msg: str
) -> tuple[WorkloadOutcome, str]:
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
            error=missing_msg,
            raw_log=wrk_text,
        ),
        serial_text,
    )


class HostXdpDriver(Driver):
    """Runs build/netkraft_host_xdp on a remote host via AF_XDP."""

    def execute_cell(
        self,
        cell: MatrixCell,
        sample: SampleSpec,
        artifact: BuildArtifact,
        env_cfg: EnvConfig,
        cell_dir: Path,
        opts: RunOptions,
    ) -> tuple[WorkloadOutcome, str]:
        host_name, mode_override = _split_alias(cell.host_alias)
        if not host_name:
            return (
                WorkloadOutcome(
                    smoke_ok=False,
                    error="host-xdp requires a remote host alias (e.g. host-xdp:msi)",
                ),
                "",
            )
        host_cfg = env_cfg.hosts.get(host_name) or HostConfig(
            name=host_name, ssh_target=host_name
        )
        mode = mode_override or host_cfg.xdp_mode
        if mode == "nic":
            return self._run_remote_nic(
                cell, sample, artifact, env_cfg, host_cfg, cell_dir, opts
            )
        return self._run_remote_veth(cell, sample, artifact, host_cfg, cell_dir, opts)

    def _sync_artifacts(
        self,
        ssh_base: list[str],
        host_cfg: HostConfig,
        artifact: BuildArtifact,
        remote_bin_dir: str,
        remote_run_dir: str,
    ) -> tuple[str, str]:
        if artifact.initrd_path is None or not artifact.initrd_path.is_file():
            raise RuntimeError("Missing xdp_port_steer.bpf.o artifact for host-xdp")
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
        return (
            f"{remote_bin_dir}/{artifact.kernel_path.name}",
            f"{remote_bin_dir}/{artifact.initrd_path.name}",
        )

    def _run_remote_veth(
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
        remote_bin, remote_bpf = self._sync_artifacts(
            ssh_base, host_cfg, artifact, remote_bin_dir, remote_run_dir
        )

        srv_if = host_cfg.xdp_if
        cli_if = host_cfg.xdp_peer_if
        cli_ns = host_cfg.xdp_client_netns
        srv_ip = host_cfg.xdp_ip
        cli_ip = host_cfg.xdp_peer_ip
        queues = max(1, cell.queues)
        do_bench = "1" if ("bench" in cell.suites or "stress" in cell.suites) else "0"
        dur = opts.bench_dur_s * 2 if "stress" in cell.suites else opts.bench_dur_s
        conns = (
            max(opts.bench_conns, 128) if "stress" in cell.suites else opts.bench_conns
        )
        entries = [
            parse_bench_entry(e) for e in (opts.bench_paths or [sample.health_path])
        ]
        bench_json = json.dumps(entries, separators=(",", ":"))
        srv_timeout = max(dur * max(len(entries), 1) + 90, 120)
        netem_args = ""
        if opts.netem_delay_ms > 0 or opts.netem_loss_pct > 0:
            parts = []
            if opts.netem_delay_ms > 0:
                half_ms = opts.netem_delay_ms / 2.0
                parts.append(f"delay {half_ms:g}ms")
            if opts.netem_loss_pct > 0:
                parts.append(f"loss {opts.netem_loss_pct:g}%")
            netem_args = " ".join(parts)
        extra_xdp_args = ""
        if opts.ring_kb > 0:
            extra_xdp_args += f" --ring-kb {opts.ring_kb}"
        if opts.cc_algo:
            extra_xdp_args += f" --cc {shlex.quote(opts.cc_algo)}"
        cli_netem_lines = ""
        if netem_args:
            if queues > 1:
                cli_netem_lines = "\n".join(
                    f'sudo ip netns exec "$CLI_NS" tc qdisc replace dev "$CLI_IF" '
                    f"parent 1:{q + 1} root netem {netem_args}"
                    for q in range(queues)
                )
            else:
                cli_netem_lines = (
                    'sudo ip netns exec "$CLI_NS" tc qdisc replace dev "$CLI_IF" '
                    f"root netem {netem_args}"
                )

        remote_script = f"""#!/usr/bin/env bash
set -euo pipefail
RUN_DIR={shlex.quote(remote_run_dir)}
BIN={shlex.quote(remote_bin)}
BPF={shlex.quote(remote_bpf)}
SRV_IF={shlex.quote(srv_if)}
CLI_IF={shlex.quote(cli_if)}
CLI_NS={shlex.quote(cli_ns)}
SRV_IP={shlex.quote(srv_ip)}
CLI_IP={shlex.quote(cli_ip)}
QUEUES={queues}
SERIAL="$RUN_DIR/serial.log"
WRK_LOG="$RUN_DIR/wrk.log"
HOST_PID=""

cleanup() {{
  if [ -n "$HOST_PID" ]; then
    sudo kill -TERM "$HOST_PID" 2>/dev/null || true
    for _ in $(seq 1 20); do
      sudo kill -0 "$HOST_PID" 2>/dev/null || break
      sleep 0.1
    done
    sudo kill -9 "$HOST_PID" 2>/dev/null || true
  fi
  sudo tc qdisc del dev "$SRV_IF" root 2>/dev/null || true
  sudo ip netns exec "$CLI_NS" tc qdisc del dev "$CLI_IF" root 2>/dev/null || true
  sudo ip link del "$SRV_IF" 2>/dev/null || true
  sudo ip netns del "$CLI_NS" 2>/dev/null || true
}}
trap cleanup EXIT INT TERM

sudo ip link del "$SRV_IF" 2>/dev/null || true
sudo ip netns del "$CLI_NS" 2>/dev/null || true
sudo ip netns add "$CLI_NS"
sudo ip link add "$SRV_IF" numrxqueues "$QUEUES" numtxqueues "$QUEUES" type veth peer name "$CLI_IF" numrxqueues "$QUEUES" numtxqueues "$QUEUES"
sudo ip link set "$CLI_IF" netns "$CLI_NS"
sudo ip addr add "$SRV_IP/24" dev "$SRV_IF"
sudo ip link set "$SRV_IF" up
sudo ip netns exec "$CLI_NS" ip addr add "$CLI_IP/24" dev "$CLI_IF"
sudo ip netns exec "$CLI_NS" ip link set lo up
sudo ip netns exec "$CLI_NS" ip link set "$CLI_IF" up
sudo ip netns exec "$CLI_NS" ip route add default via "$SRV_IP" dev "$CLI_IF" || true
sudo ethtool -K "$SRV_IF" tx off rx off tso off gso off gro off >/dev/null 2>&1 || true
sudo ip netns exec "$CLI_NS" ethtool -K "$CLI_IF" tx off rx off tso off gso off gro off >/dev/null 2>&1 || true

if [ -n {shlex.quote(netem_args)} ]; then
  sudo tc qdisc replace dev "$SRV_IF" root netem {netem_args}
fi

# CPU-pinned wrk cells: XPS pins the TX queue to each sender CPU, so a
# wrk process keeps its intended queue. Kernel-generated ACK and FIN
# packets can still leave on another queue because softirq may run on a
# different CPU. The per-flow steering below overrides XPS for IPv4
# traffic and keeps every socket on one queue.
if [ "$QUEUES" -gt 1 ]; then
  for q in $(seq 0 $((QUEUES - 1))); do
    HEX=$(printf '%x' $((1 << q)))
    sudo ip netns exec "$CLI_NS" sh -c "echo $HEX > /sys/class/net/$CLI_IF/queues/tx-$q/xps_cpus" 2>/dev/null || true
  done

  # Emulate real-NIC RSS on the veth pair. veth mirrors the sender's TX
  # queue choice onto the receiver's RX queue, and one AF_XDP shard owns
  # each RX queue. The kernel drops an XDP redirect to a socket that does
  # not own the arrival queue, so one flow must never change queues.
  # mqprio installs a select_queue hook that maps skb->priority to a
  # fixed TX queue before XPS runs. Egress u32 filters derive the
  # priority from the low four source-port bits, so every packet of one
  # socket, including softirq ACK and FIN packets, reaches one RX queue
  # and one shard.
  sudo ip netns exec "$CLI_NS" tc qdisc add dev "$CLI_IF" root handle 1: mqprio \\
      num_tc "$QUEUES" map $(seq -s ' ' 0 $((QUEUES - 1))) \\
      queues $(for q in $(seq 0 $((QUEUES - 1))); do printf '%s ' "1@$q"; done) hw 0
  sudo ip netns exec "$CLI_NS" tc qdisc add dev "$CLI_IF" clsact
  for b in $(seq 0 15); do
    prio=$(( (b * QUEUES) / 16 ))
    val=$(printf '0x%04x' "$b")
    sudo ip netns exec "$CLI_NS" tc filter add dev "$CLI_IF" egress protocol ip \\
        pref $((10 + b)) u32 match u16 $val 0x000f at 20 \\
        action skbedit priority $prio
  done
fi
{cli_netem_lines}

# Warm ARP neighbour entry before launching AF_XDP.
sudo ip netns exec "$CLI_NS" ping -c 1 -W 1 "$SRV_IP" >/dev/null 2>&1 || true

SRV_CPU_PREFIX=""
if [ "$QUEUES" -gt 1 ]; then
  NCPUS=$(nproc)
  if [ "$NCPUS" -ge $((QUEUES * 2)) ]; then
    SRV_CPU_PREFIX="taskset -c $QUEUES-$((QUEUES * 2 - 1))"
  fi
fi

sudo timeout {srv_timeout} $SRV_CPU_PREFIX "$BIN" \\
  --xdp "$SRV_IF" \\
  --queues "$QUEUES" \\
  --ports {sample.guest_port} \\
  --spin-us {host_cfg.xdp_spin_us} \\
  --bpf "$BPF" \\
  --ip "$SRV_IP" \\
  --gw "$CLI_IP"{extra_xdp_args} >"$SERIAL" 2>&1 < /dev/null &
HOST_PID=$!

# Find the actual netkraft_host_xdp PID (comm truncated to 15 chars).
APP_PID=""
for _ in $(seq 1 20); do
  APP_PID=$(pgrep -x netkraft_host_x | tail -1 || true)
  [ -n "$APP_PID" ] && break
  sleep 0.1
done
if [ -z "$APP_PID" ]; then
  APP_PID="$HOST_PID"
fi

URL="http://$SRV_IP:{sample.guest_port}{sample.health_path}"
READY=0
for i in $(seq 1 30); do
  CODE=$(sudo ip netns exec "$CLI_NS" curl -s -o /dev/null --max-time 2 -w "%{{http_code}}" "$URL" || echo 000)
  if [ "$CODE" = "{sample.health_expect_status}" ]; then READY=1; break; fi
  sudo kill -0 "$HOST_PID" 2>/dev/null || break
  sleep 0.3
done

if [ "$READY" != "1" ]; then
  SERIAL="$SERIAL" python3 - <<'PY' > "$RUN_DIR/result.json"
import json, os
tail = ""
try:
    tail = open(os.environ["SERIAL"]).read()[-400:]
except OSError:
    pass
print(json.dumps({{"smoke_ok": False,
    "error": "netkraft_host_xdp health timeout; serial tail: " + tail}}))
PY
  exit 0
fi

SMOKE_ERR=0
for i in 1 2 3 4 5; do
  CODE=$(sudo ip netns exec "$CLI_NS" curl -s -o /dev/null --max-time 5 -w "%{{http_code}}" "$URL" || echo 000)
  [ "$CODE" = "{sample.health_expect_status}" ] || SMOKE_ERR=$((SMOKE_ERR + 1))
done

: > "$WRK_LOG"
export RUN_DIR="$RUN_DIR"
export WRK_LOG="$WRK_LOG"
export WRK_BIN={shlex.quote(host_cfg.wrk_bin)}
export THREADS={opts.bench_threads}
export CONNS={conns}
export DUR={dur}
export TARGET="http://{shlex.quote(srv_ip)}:{sample.guest_port}"
export SMOKE_ERR="$SMOKE_ERR"
export SERVER_PID="$APP_PID"
export EXPECT_BUSY_MIN={opts.min_server_busy_pct}
export BENCH_JSON={shlex.quote(bench_json if do_bench == "1" else "[]")}
export QUEUES="$QUEUES"
if [ "$QUEUES" -eq 1 ]; then
  sudo ip netns exec "$CLI_NS" env \\
    RUN_DIR="$RUN_DIR" WRK_LOG="$WRK_LOG" WRK_BIN="$WRK_BIN" \\
    THREADS="$THREADS" CONNS="$CONNS" DUR="$DUR" TARGET="$TARGET" \\
    SMOKE_ERR="$SMOKE_ERR" SERVER_PID="$SERVER_PID" \\
    EXPECT_BUSY_MIN="$EXPECT_BUSY_MIN" BENCH_JSON="$BENCH_JSON" \\
    python3 - <<'PY' > "$RUN_DIR/result.json"
{remote_bench_script()}
PY
else
  sudo ip netns exec "$CLI_NS" env \\
    RUN_DIR="$RUN_DIR" WRK_LOG="$WRK_LOG" WRK_BIN="$WRK_BIN" \\
    CONNS="$CONNS" DUR="$DUR" TARGET="$TARGET" QUEUES="$QUEUES" \\
    SMOKE_ERR="$SMOKE_ERR" SERVER_PID="$SERVER_PID" \\
    EXPECT_BUSY_MIN="$EXPECT_BUSY_MIN" BENCH_JSON="$BENCH_JSON" \\
    python3 - <<'PY' > "$RUN_DIR/result.json"
import json, os, re, subprocess, time, urllib.request

def parse_wrk(text):
    def num(pat, default=0.0):
        m = re.search(pat, text, re.MULTILINE)
        return float(m.group(1)) if m else default
    def lat_ms(pct):
        m = re.search(rf"^\\s*{{pct}}%\\s+([0-9.]+)(us|ms|s)\\s*$", text, re.MULTILINE)
        if not m: return 0.0
        v, u = float(m.group(1)), m.group(2)
        return round(v / 1000.0 if u == "us" else (v * 1000.0 if u == "s" else v), 3)
    sm = re.search(r"Socket errors:\\s*connect\\s*(\\d+),\\s*read\\s*(\\d+),\\s*write\\s*(\\d+),\\s*timeout\\s*(\\d+)", text)
    nm = re.search(r"Non-2xx or 3xx responses:\\s*(\\d+)", text, re.IGNORECASE)
    return {{
        "req_s": num(r"Requests/sec:\\s*([0-9]+(?:\\.[0-9]+)?)"),
        "p50_ms": lat_ms(50),
        "p99_ms": lat_ms(99),
        "non2xx": int(nm.group(1)) if nm else 0,
        "socket_errors": sum(int(sm.group(i)) for i in range(1, 5)) if sm else 0,
    }}

def cpu_ticks(pid):
    try:
        parts = open(f"/proc/{{pid}}/stat").read().rsplit(")", 1)[1].split()
        return int(parts[11]) + int(parts[12])
    except Exception:
        return None

run_dir = os.environ["RUN_DIR"]
wrk_log = os.environ["WRK_LOG"]
wrk_bin = os.environ["WRK_BIN"]
queues = int(os.environ["QUEUES"])
conns_total = int(os.environ["CONNS"])
dur = os.environ["DUR"]
target = os.environ["TARGET"]
smoke_err = int(os.environ["SMOKE_ERR"])
srv_pid = os.environ["SERVER_PID"]
expect_busy_min = float(os.environ["EXPECT_BUSY_MIN"])
entries = json.loads(os.environ["BENCH_JSON"])
clk = os.sysconf("SC_CLK_TCK")
per_q = max(1, conns_total // queues)

rows = []
log_parts = []
error = ""
for idx, ent in enumerate(entries):
    method, path = ent["method"], ent["path"]
    label = path if method == "GET" else f"{{method}} {{path}}"
    url = target + path
    cmd_tail = [url]
    if method != "GET":
        lua_p = os.path.join(run_dir, f"bench-{{idx}}.lua")
        open(lua_p, "w").write(f"wrk.method = '{{method}}'\\n")
        cmd_tail = ["-s", lua_p, url]
    t0 = time.monotonic()
    c0 = cpu_ticks(srv_pid)
    procs = [
        subprocess.Popen(
            ["taskset", "-c", str(q), wrk_bin, "-t1", f"-c{{per_q}}", f"-d{{dur}}s", "--latency", *cmd_tail],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
        for q in range(queues)
    ]
    outs = [p.communicate()[0] for p in procs]
    dt = max(time.monotonic() - t0, 1e-6)
    c1 = cpu_ticks(srv_pid)
    busy = round(((c1 - c0) / clk) / dt * 100.0, 1) if (c0 is not None and c1 is not None) else -1.0
    parsed = [parse_wrk(o) for o in outs]
    for q, o in enumerate(outs):
        log_parts.append(f"=== {{label}} q={{q}} ===\\n{{o}}")
    row = {{
        "path": label,
        "req_s": round(sum(r["req_s"] for r in parsed), 2),
        "p50_ms": round(max(r["p50_ms"] for r in parsed), 3),
        "p99_ms": round(max(r["p99_ms"] for r in parsed), 3),
        "non2xx": sum(r["non2xx"] for r in parsed),
        "socket_errors": sum(r["socket_errors"] for r in parsed),
        "health_after": True,
        "server_busy_pct": busy,
    }}
    rows.append(row)
    if busy >= 0 and busy < expect_busy_min and not error:
        error = f"load anomaly: server peaked at {{busy}}% of one core, expected >= {{expect_busy_min}}%"

open(wrk_log, "w").write("\\n".join(log_parts))
first = rows[0] if rows else {{"req_s": 0.0, "p50_ms": 0.0, "p99_ms": 0.0, "non2xx": 0, "socket_errors": 0}}
out = {{
    "smoke_ok": (smoke_err == 0 and not error and all(r["non2xx"] == 0 and r["socket_errors"] == 0 for r in rows)),
    "req_s": first["req_s"],
    "p50_ms": first["p50_ms"],
    "p99_ms": first["p99_ms"],
    "non2xx": sum(r["non2xx"] for r in rows),
    "socket_errors": sum(r["socket_errors"] for r in rows),
    "bench": rows,
    "error": error,
}}
print(json.dumps(out))
PY
fi

echo "--- XDP queue stats ---" >> "$SERIAL"
sudo ethtool -S "$SRV_IF" 2>/dev/null | grep -E "rx_queue_|tx_queue_" >> "$SERIAL" || true
sudo chown -R "$(id -u):$(id -g)" "$RUN_DIR" 2>/dev/null || true
"""
        runner_local = cell_dir / "remote_host_xdp_runner.sh"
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
        return _parse_result_files(
            cell_dir, "missing result.json from host-xdp veth run"
        )

    def _run_remote_nic(
        self,
        cell: MatrixCell,
        sample: SampleSpec,
        artifact: BuildArtifact,
        env_cfg: EnvConfig,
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
        remote_bin, remote_bpf = self._sync_artifacts(
            ssh_base, host_cfg, artifact, remote_bin_dir, remote_run_dir
        )

        nic_if = host_cfg.xdp_nic_if
        queues = max(1, cell.queues)
        do_bench = "bench" in cell.suites or "stress" in cell.suites
        dur = opts.bench_dur_s * 2 if "stress" in cell.suites else opts.bench_dur_s
        conns = (
            max(opts.bench_conns, 128) if "stress" in cell.suites else opts.bench_conns
        )
        entries = [
            parse_bench_entry(e) for e in (opts.bench_paths or [sample.health_path])
        ]
        dial = host_cfg.bench_dial or host_cfg.bench_bind
        srv_timeout = max(dur * max(len(entries), 1) + 120, 180)

        remote_script = f"""#!/usr/bin/env bash
set -euo pipefail
RUN_DIR={shlex.quote(remote_run_dir)}
BIN={shlex.quote(remote_bin)}
BPF={shlex.quote(remote_bpf)}
NIC={shlex.quote(nic_if)}
SERIAL="$RUN_DIR/serial.log"
HOST_PID=""
ORIG_GRO=$(ethtool -k "$NIC" 2>/dev/null | awk '/generic-receive-offload:/{{print $2}}' || echo on)

cleanup() {{
  if [ -n "$HOST_PID" ]; then
    sudo kill -TERM "$HOST_PID" 2>/dev/null || true
    for _ in $(seq 1 20); do
      sudo kill -0 "$HOST_PID" 2>/dev/null || break
      sleep 0.1
    done
    sudo kill -9 "$HOST_PID" 2>/dev/null || true
  fi
  sudo ethtool -K "$NIC" gro "$ORIG_GRO" >/dev/null 2>&1 || true
  sudo chown -R "$(id -u):$(id -g)" "$RUN_DIR" 2>/dev/null || true
}}
trap cleanup EXIT INT TERM

sudo ethtool -K "$NIC" gro off >/dev/null 2>&1 || true
sudo timeout {srv_timeout} "$BIN" \\
  --xdp "$NIC" \\
  --queues {queues} \\
  --ports {sample.guest_port} \\
  --spin-us {host_cfg.xdp_spin_us} \\
  --bpf "$BPF" >"$SERIAL" 2>&1 &
HOST_PID=$!

for _ in $(seq 1 40); do
  if grep -q "netkraft-host: up" "$SERIAL" 2>/dev/null; then break; fi
  sudo kill -0 "$HOST_PID" 2>/dev/null || break
  sleep 0.2
done

APP_PID=""
for _ in $(seq 1 20); do
  APP_PID=$(pgrep -x netkraft_host_x | tail -1 || true)
  [ -n "$APP_PID" ] && break
  sleep 0.1
done
if [ -z "$APP_PID" ]; then
  APP_PID="$HOST_PID"
fi

echo "NKTEST_SERVER_UP {sample.guest_port} $APP_PID"
# Wait until the controller closes stdin or timeout fires.
cat >/dev/null || true
"""
        runner_local = cell_dir / "remote_host_xdp_nic.sh"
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

        proc = subprocess.Popen(
            [*ssh_base, f"bash {shlex.quote(remote_run_dir + '/run.sh')}"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            server_up = ""
            deadline = time.monotonic() + 20.0
            assert proc.stdout is not None
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                server_up += line
                if line.startswith("NKTEST_SERVER_UP "):
                    break
            generator_bench_cell(
                cell=cell,
                sample=sample,
                env_cfg=env_cfg,
                cell_dir=cell_dir,
                ssh_base=ssh_base,
                server_up=server_up,
                entries=entries,
                do_bench=do_bench,
                conns=conns,
                dur=dur,
                dial=dial,
                opts=opts,
            )
        finally:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

        subprocess.run(
            [
                "rsync",
                "-az",
                f"{host_cfg.ssh_target}:{remote_run_dir}/serial.log",
                f"{cell_dir}/",
            ],
            check=False,
        )
        return _parse_result_files(
            cell_dir, "missing result.json from host-xdp nic run"
        )

    def gc(
        self, env_cfg: EnvConfig, max_age_minutes: int = 60, dry_run: bool = False
    ) -> list[str]:
        return []
