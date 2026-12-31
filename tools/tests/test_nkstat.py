"""Unit tests for tools/nkstat.py."""

from __future__ import annotations

import http.server
import os
import struct
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS_DIR))

import nkstat


def _build_snapshot(
    seq: int = 4,
    pid: int = 1234,
    uptime_ms: int = 5500,
    backend: int = 3,
    active_shards: int = 2,
    ring_bytes: int = 524288,
    mtu: int = 1500,
    cc_algo: int = 1,
    flags: int = 1,
) -> bytes:
    buf = bytearray(nkstat.TOTAL_SIZE)
    struct.pack_into(
        nkstat.HEADER_FMT,
        buf,
        0,
        nkstat.STATS_MAGIC,
        nkstat.STATS_VERSION,
        nkstat.TOTAL_SIZE,
        seq,
        pid,
        uptime_ms,
        backend,
        active_shards,
        ring_bytes,
        mtu,
        cc_algo,
        flags,
    )
    for i in range(active_shards):
        off = nkstat.HEADER_SIZE + i * nkstat.SHARD_SIZE
        struct.pack_into(
            nkstat.SHARD_FMT,
            buf,
            off,
            1000 + i,
            2000 + i,
            0,
            10 + i,
            20 + i,
            3 + i,
            1,
            5 + i,
            0,
            0,
            4000 - i,
            1,
            0,
            0,
        )
    return bytes(buf)


class NkstatTests(unittest.TestCase):
    def test_decode_and_format_show_and_prom(self) -> None:
        raw = _build_snapshot()
        snap = nkstat.decode_stats(raw)
        self.assertEqual(snap["backend"], "af_xdp")
        self.assertEqual(snap["cc_algo"], "cubic")
        self.assertEqual(snap["active_shards"], 2)
        self.assertEqual(snap["shards"][0]["rx_frames"], 1000)
        self.assertEqual(snap["shards"][1]["tx_frames"], 2001)

        table = nkstat.format_table(snap)
        self.assertIn("backend=af_xdp", table)
        self.assertIn("1000", table)
        self.assertIn("2001", table)

        prom = nkstat.format_prom(snap)
        self.assertIn('netkraft_shard_rx_frames_total{shard="0"} 1000', prom)
        self.assertIn('netkraft_shard_tx_frames_total{shard="1"} 2001', prom)
        self.assertIn("netkraft_mtu_bytes 1500", prom)
        self.assertIn("netkraft_ring_bytes 524288", prom)

    def test_read_stats_and_http_metrics_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "stats.bin")
            with open(p, "wb") as f:
                f.write(_build_snapshot(seq=8))
            snap = nkstat.read_stats(p)
            self.assertEqual(snap["seq"], 8)

            srv = http.server.HTTPServer(("127.0.0.1", 0), nkstat.make_handler(p))
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(f"http://127.0.0.1:{port}/healthz") as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.read(), b"ok\n")
                with opener.open(f"http://127.0.0.1:{port}/metrics") as r:
                    self.assertEqual(r.status, 200)
                    body = r.read().decode("utf-8")
                    self.assertIn('netkraft_shard_rx_frames_total{shard="0"} 1000', body)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_rejects_bad_magic(self) -> None:
        bad = bytearray(_build_snapshot())
        bad[0] ^= 0xFF
        with self.assertRaises(ValueError):
            nkstat.decode_stats(bytes(bad))

    def test_rejects_odd_seq(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "odd.bin")
            with open(p, "wb") as f:
                f.write(_build_snapshot(seq=3))
            with self.assertRaises(RuntimeError):
                nkstat.read_stats(p, retries=2)


if __name__ == "__main__":
    unittest.main()
