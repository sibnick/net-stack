#!/usr/bin/env python3
"""nkstat: inspect and export NetKraft shared-memory runtime telemetry."""

from __future__ import annotations

import argparse
import http.server
import struct
import sys
import time
from typing import Any

STATS_MAGIC = 0x4E4B535441543031
STATS_VERSION = 1
MAX_SHARDS = 16

HEADER_FMT = "<QIIQQQIIIIII"
HEADER_SIZE = struct.calcsize(HEADER_FMT)
SHARD_FMT = "<QQQQQIIIIIIIIII"
SHARD_SIZE = struct.calcsize(SHARD_FMT)
TOTAL_SIZE = HEADER_SIZE + MAX_SHARDS * SHARD_SIZE

assert HEADER_SIZE == 64
assert SHARD_SIZE == 80
assert TOTAL_SIZE == 1344

BACKEND_NAMES = {0: "loopback", 1: "tap", 2: "raw", 3: "af_xdp"}
CC_NAMES = {0: "newreno", 1: "cubic", 2: "bbr"}


def decode_stats(raw: bytes) -> dict[str, Any]:
    """Decode one snapshot buffer matching struct netkraft_host_stats."""
    if len(raw) < TOTAL_SIZE:
        raise ValueError(f"stats buffer too small: {len(raw)} < {TOTAL_SIZE}")
    magic, ver, sz, seq, pid, uptime_ms, backend, active_shards, ring_bytes, mtu, cc_algo, flags = struct.unpack_from(
        HEADER_FMT, raw, 0
    )
    if magic != STATS_MAGIC:
        raise ValueError(f"bad stats magic: 0x{magic:016x}")
    if ver != STATS_VERSION:
        raise ValueError(f"unsupported stats version: {ver}")
    if sz < TOTAL_SIZE:
        raise ValueError(f"unexpected struct_size: {sz}")
    n = min(active_shards, MAX_SHARDS)
    shards = []
    for i in range(n):
        off = HEADER_SIZE + i * SHARD_SIZE
        vals = struct.unpack_from(SHARD_FMT, raw, off)
        shards.append(
            {
                "shard": i,
                "rx_frames": vals[0],
                "tx_frames": vals[1],
                "rx_missteered": vals[2],
                "timer_firings": vals[3],
                "wake_events": vals[4],
                "active_tcp": vals[5],
                "active_udp": vals[6],
                "time_wait": vals[7],
                "rx_pending": vals[8],
                "tx_pending": vals[9],
                "free_umem_frames": vals[10],
                "zero_copy": vals[11],
                "tx_csum_offload": vals[12],
                "xdp_tx_invalid_descs": vals[13],
                "xdp_rx_ring_full": vals[14],
            }
        )
    return {
        "seq": seq,
        "pid": pid,
        "uptime_ms": uptime_ms,
        "backend": BACKEND_NAMES.get(backend, str(backend)),
        "active_shards": active_shards,
        "ring_bytes": ring_bytes,
        "mtu": mtu,
        "cc_algo": CC_NAMES.get(cc_algo, str(cc_algo)),
        "flags": flags,
        "shards": shards,
    }


def read_stats(path: str, retries: int = 16) -> dict[str, Any]:
    """Read a seqlock-consistent snapshot from a shared-memory stats file."""
    for _ in range(retries):
        with open(path, "rb") as f:
            raw = f.read(TOTAL_SIZE)
        if len(raw) < TOTAL_SIZE:
            time.sleep(0.002)
            continue
        seq1 = struct.unpack_from("<Q", raw, 16)[0]
        if (seq1 & 1) != 0:
            time.sleep(0.001)
            continue
        snap = decode_stats(raw)
        with open(path, "rb") as f:
            seq2_raw = f.read(24)
        if len(seq2_raw) < 24:
            continue
        seq2 = struct.unpack_from("<Q", seq2_raw, 16)[0]
        if seq1 == seq2:
            return snap
        time.sleep(0.001)
    raise RuntimeError(f"failed to read consistent stats snapshot from {path}")


def format_table(snap: dict[str, Any]) -> str:
    """Render a human-readable runtime and per-shard summary table."""
    lines = [
        f"pid={snap['pid']} backend={snap['backend']} shards={snap['active_shards']} "
        f"ring_bytes={snap['ring_bytes']} mtu={snap['mtu']} cc={snap['cc_algo']} "
        f"uptime_ms={snap['uptime_ms']} seq={snap['seq']}",
        f"{'SHARD':>5} {'RX':>12} {'TX':>12} {'MISS':>8} {'TIMERS':>10} {'WAKE':>10} "
        f"{'TCP':>6} {'UDP':>5} {'TW':>6} {'FREE_UMEM':>9} {'ZC':>2} {'CSUM':>4}",
    ]
    for s in snap["shards"]:
        lines.append(
            f"{s['shard']:>5} {s['rx_frames']:>12} {s['tx_frames']:>12} "
            f"{s['rx_missteered']:>8} {s['timer_firings']:>10} {s['wake_events']:>10} "
            f"{s['active_tcp']:>6} {s['active_udp']:>5} {s['time_wait']:>6} "
            f"{s['free_umem_frames']:>9} {s['zero_copy']:>2} {s['tx_csum_offload']:>4}"
        )
    return "\n".join(lines)


def format_prom(snap: dict[str, Any]) -> str:
    """Render Prometheus text exposition format."""
    lines = [
        "# TYPE netkraft_uptime_seconds gauge",
        f"netkraft_uptime_seconds {snap['uptime_ms'] / 1000.0:.3f}",
        "# TYPE netkraft_ring_bytes gauge",
        f"netkraft_ring_bytes {snap['ring_bytes']}",
        "# TYPE netkraft_mtu_bytes gauge",
        f"netkraft_mtu_bytes {snap['mtu']}",
        "# TYPE netkraft_active_shards gauge",
        f"netkraft_active_shards {snap['active_shards']}",
        "# TYPE netkraft_shard_rx_frames_total counter",
        "# TYPE netkraft_shard_tx_frames_total counter",
        "# TYPE netkraft_shard_rx_missteered_total counter",
        "# TYPE netkraft_shard_timer_firings_total counter",
        "# TYPE netkraft_shard_wake_events_total counter",
        "# TYPE netkraft_shard_active_tcp gauge",
        "# TYPE netkraft_shard_active_udp gauge",
        "# TYPE netkraft_shard_time_wait gauge",
        "# TYPE netkraft_shard_rx_pending gauge",
        "# TYPE netkraft_shard_tx_pending gauge",
        "# TYPE netkraft_shard_free_umem_frames gauge",
        "# TYPE netkraft_shard_xdp_tx_invalid_descs_total counter",
        "# TYPE netkraft_shard_xdp_rx_ring_full_total counter",
    ]
    for s in snap["shards"]:
        lbl = f'shard="{s["shard"]}"'
        lines.append(f"netkraft_shard_rx_frames_total{{{lbl}}} {s['rx_frames']}")
        lines.append(f"netkraft_shard_tx_frames_total{{{lbl}}} {s['tx_frames']}")
        lines.append(f"netkraft_shard_rx_missteered_total{{{lbl}}} {s['rx_missteered']}")
        lines.append(f"netkraft_shard_timer_firings_total{{{lbl}}} {s['timer_firings']}")
        lines.append(f"netkraft_shard_wake_events_total{{{lbl}}} {s['wake_events']}")
        lines.append(f"netkraft_shard_active_tcp{{{lbl}}} {s['active_tcp']}")
        lines.append(f"netkraft_shard_active_udp{{{lbl}}} {s['active_udp']}")
        lines.append(f"netkraft_shard_time_wait{{{lbl}}} {s['time_wait']}")
        lines.append(f"netkraft_shard_rx_pending{{{lbl}}} {s['rx_pending']}")
        lines.append(f"netkraft_shard_tx_pending{{{lbl}}} {s['tx_pending']}")
        lines.append(f"netkraft_shard_free_umem_frames{{{lbl}}} {s['free_umem_frames']}")
        lines.append(f"netkraft_shard_xdp_tx_invalid_descs_total{{{lbl}}} {s['xdp_tx_invalid_descs']}")
        lines.append(f"netkraft_shard_xdp_rx_ring_full_total{{{lbl}}} {s['xdp_rx_ring_full']}")
    return "\n".join(lines) + "\n"


def make_handler(stats_path: str) -> type[http.server.BaseHTTPRequestHandler]:
    class MetricsHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/healthz":
                body = b"ok\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path != "/metrics":
                self.send_response(404)
                self.end_headers()
                return
            try:
                body = format_prom(read_stats(stats_path)).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except OSError as exc:
                msg = f"unavailable: {exc}\n".encode("utf-8")
                self.send_response(503)
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)

        def log_message(self, fmt: str, *args: object) -> None:
            return

    return MetricsHandler


def cmd_show(args: argparse.Namespace) -> int:
    print(format_table(read_stats(args.path)))
    return 0


def cmd_prom(args: argparse.Namespace) -> int:
    sys.stdout.write(format_prom(read_stats(args.path)))
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    prev = read_stats(args.path)
    prev_t = time.monotonic()
    count = 0
    while args.count <= 0 or count < args.count:
        time.sleep(args.interval)
        cur = read_stats(args.path)
        now = time.monotonic()
        dt = max(now - prev_t, 1e-6)
        drx = sum(s["rx_frames"] for s in cur["shards"]) - sum(s["rx_frames"] for s in prev["shards"])
        dtx = sum(s["tx_frames"] for s in cur["shards"]) - sum(s["tx_frames"] for s in prev["shards"])
        print(f"uptime_ms={cur['uptime_ms']} rx_fps={drx / dt:.1f} tx_fps={dtx / dt:.1f}")
        sys.stdout.flush()
        prev = cur
        prev_t = now
        count += 1
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    host, port_s = args.listen.rsplit(":", 1)
    srv = http.server.HTTPServer((host, int(port_s)), make_handler(args.path))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect NetKraft runtime telemetry")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_show = sub.add_parser("show", help="Print formatted snapshot table")
    p_show.add_argument("path")
    p_show.set_defaults(func=cmd_show)

    p_prom = sub.add_parser("prom", help="Print Prometheus metrics")
    p_prom.add_argument("path")
    p_prom.set_defaults(func=cmd_prom)

    p_watch = sub.add_parser("watch", help="Print live RX/TX frame rate deltas")
    p_watch.add_argument("path")
    p_watch.add_argument("--interval", type=float, default=1.0)
    p_watch.add_argument("--count", type=int, default=0)
    p_watch.set_defaults(func=cmd_watch)

    p_serve = sub.add_parser("serve", help="Serve Prometheus /metrics endpoint")
    p_serve.add_argument("path")
    p_serve.add_argument("--listen", default="127.0.0.1:9108")
    p_serve.set_defaults(func=cmd_serve)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
