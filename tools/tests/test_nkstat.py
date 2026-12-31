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
            7 + i,
            11 + i,
        )
    return bytes(buf)


class NkstatTests(unittest.TestCase):
    def test_abi_sizes_and_multishard_offsets(self) -> None:
        self.assertEqual(nkstat.HEADER_SIZE, 64)
        self.assertEqual(nkstat.SHARD_SIZE, 80)
        self.assertEqual(nkstat.TOTAL_SIZE, 1344)

        raw = bytearray(1344)
        struct.pack_into(
            "<QIIQQQIIIIII",
            raw,
            0,
            0x4E4B535441543031,
            1,
            1344,
            12,
            4321,
            9900,
            3,
            3,
            262144,
            1500,
            2,
            1,
        )
        for i in range(3):
            base = 64 + i * 80
            struct.pack_into(
                "<QQQQQIIIIIIIIII",
                raw,
                base,
                10000 + i * 100 + 1,
                20000 + i * 100 + 2,
                30000 + i * 100 + 3,
                40000 + i * 100 + 4,
                50000 + i * 100 + 5,
                10 + i,
                20 + i,
                30 + i,
                40 + i,
                50 + i,
                600 + i,
                i & 1,
                (i + 1) & 1,
                70 + i,
                80 + i,
            )

        snap = nkstat.decode_stats(bytes(raw))
        self.assertEqual(snap["active_shards"], 3)
        for i in range(3):
            s = snap["shards"][i]
            self.assertEqual(s["shard"], i)
            self.assertEqual(s["rx_frames"], 10000 + i * 100 + 1)
            self.assertEqual(s["tx_frames"], 20000 + i * 100 + 2)
            self.assertEqual(s["rx_missteered"], 30000 + i * 100 + 3)
            self.assertEqual(s["timer_firings"], 40000 + i * 100 + 4)
            self.assertEqual(s["wake_events"], 50000 + i * 100 + 5)
            self.assertEqual(s["active_tcp"], 10 + i)
            self.assertEqual(s["active_udp"], 20 + i)
            self.assertEqual(s["time_wait"], 30 + i)
            self.assertEqual(s["rx_pending"], 40 + i)
            self.assertEqual(s["tx_pending"], 50 + i)
            self.assertEqual(s["free_umem_frames"], 600 + i)
            self.assertEqual(s["zero_copy"], i & 1)
            self.assertEqual(s["tx_csum_offload"], (i + 1) & 1)
            self.assertEqual(s["xdp_tx_invalid_descs"], 70 + i)
            self.assertEqual(s["xdp_rx_ring_full"], 80 + i)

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
        self.assertIn('netkraft_shard_xdp_tx_invalid_descs_total{shard="0"} 7', prom)
        self.assertIn('netkraft_shard_xdp_rx_ring_full_total{shard="1"} 12', prom)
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
