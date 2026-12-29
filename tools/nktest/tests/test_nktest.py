"""Unit tests for the nktest toolchain."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

NKTEST_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(NKTEST_ROOT))

from nktest.builder import compose_defconfig, render_topology_fragment
from nktest.config import REPO_ROOT, discover_samples, load_env_config, load_sample
from nktest.drivers.qemu import _build_qemu_cmd
from nktest.planner import MatrixCell, expand_matrix
from nktest.reporter import CellResult, analyze_serial_log, write_reports
from nktest.workloads import parse_wrk_output, render_cloud_client_script


class NktestCoreTests(unittest.TestCase):
    def test_discover_samples_finds_nginx_and_elfloader(self) -> None:
        samples = {s.name: s for s in discover_samples(REPO_ROOT)}
        self.assertIn("nginx", samples)
        self.assertEqual(samples["nginx"].kind, "native")
        self.assertEqual(samples["nginx"].guest_port, 80)
        self.assertTrue(samples["nginx"].embed_initrd)
        self.assertIn("go-gin", samples)
        self.assertEqual(samples["go-gin"].kind, "elfloader")
        self.assertIn("host", samples)
        self.assertEqual(samples["host"].kind, "host")
        self.assertEqual(samples["host"].guest_port, 80)
        self.assertEqual(samples["host"].supported_envs, ["host"])

    def test_expand_matrix_supports_host_envs(self) -> None:
        cfg = load_env_config(NKTEST_ROOT / "env.example.toml")
        plan = expand_matrix(
            samples=["host"],
            envs=["host:loopback", "host", "host:msi"],
            vcpus_list=[1],
            queues_list=[1],
            suites=["smoke"],
            env_cfg=cfg,
        )
        self.assertEqual(len(plan.cells), 3)
        self.assertEqual(plan.estimated_cost_usd, 0.0)
        self.assertEqual(plan.cells[0].driver_name, "host")
        self.assertEqual(plan.cells[0].host_alias, "loopback")

    def test_load_env_config_from_example_toml(self) -> None:
        cfg = load_env_config(NKTEST_ROOT / "env.example.toml")
        self.assertIn("msi", cfg.hosts)
        self.assertEqual(cfg.hosts["msi"].tap_if, "tap0")
        self.assertEqual(cfg.aws.instance_types["4"], "c6a.xlarge")
        self.assertEqual(cfg.gcp.machine_types["4"], "c3-standard-4")

    def test_expand_matrix_skips_queues_gt_vcpus_by_default(self) -> None:
        cfg = load_env_config(NKTEST_ROOT / "env.example.toml")
        plan = expand_matrix(
            samples=["nginx"],
            envs=["qemu:msi", "ec2", "gcp"],
            vcpus_list=[1, 2, 4],
            queues_list=[1, 2, 4],
            suites=["smoke", "bench"],
            env_cfg=cfg,
        )
        # Valid (vcpus, queues) pairs: (1,1), (2,1), (2,2), (4,1), (4,2), (4,4) = 6 per env -> 18 total
        self.assertEqual(len(plan.cells), 18)
        self.assertGreater(plan.estimated_cost_usd, 0.0)
        for cell in plan.cells:
            self.assertLessEqual(cell.queues, cell.vcpus)

    def test_micro_httpd_sample_declares_variants(self) -> None:
        sample = load_sample("micro-httpd", REPO_ROOT)
        self.assertEqual(sample.kind, "native")
        self.assertEqual(sample.guest_port, 3000)
        self.assertEqual(
            sorted(sample.variants),
            [
                "fork-lwip",
                "fork-netkraft",
                "linux-gcc",
                "nk-guest",
                "staging-lwip",
                "staging-netkraft",
            ],
        )
        self.assertEqual(sample.variants["fork-lwip"]["defconfig"], "defconfig-lwip")
        self.assertEqual(sample.variants["fork-lwip"]["make_args"], ["STACK=lwip"])
        self.assertEqual(sample.variants["fork-netkraft"]["make_args"], [])
        self.assertEqual(sample.variants["nk-guest"]["build"], "nk-guest")
        self.assertEqual(
            sample.variants["staging-netkraft"]["defconfig"], "defconfig-netkraft"
        )

    def test_expand_matrix_expands_variants_into_cell_ids(self) -> None:
        cfg = load_env_config(NKTEST_ROOT / "env.example.toml")
        plan = expand_matrix(
            samples=["micro-httpd"],
            envs=["qemu:msi"],
            vcpus_list=[1],
            queues_list=[1],
            suites=["smoke"],
            env_cfg=cfg,
            variants=["fork-netkraft", "fork-lwip"],
        )
        self.assertEqual(len(plan.cells), 2)
        self.assertEqual(
            [c.cell_id for c in plan.cells],
            [
                "micro-httpd-fork-netkraft__qemu-msi__v1_q1",
                "micro-httpd-fork-lwip__qemu-msi__v1_q1",
            ],
        )
        # Cells without variants keep the original ID shape.
        plain = expand_matrix(
            samples=["micro-httpd"],
            envs=["qemu:msi"],
            vcpus_list=[1],
            queues_list=[1],
            suites=["smoke"],
            env_cfg=cfg,
        )
        self.assertEqual(plain.cells[0].cell_id, "micro-httpd__qemu-msi__v1_q1")

    def test_compose_defconfig_selects_variant_defconfig(self) -> None:
        cfg = load_env_config(NKTEST_ROOT / "env.example.toml")
        sample = load_sample("micro-httpd", REPO_ROOT)
        lwip_cell = MatrixCell(
            sample="micro-httpd",
            env_spec="qemu:msi",
            vcpus=1,
            queues=1,
            suites=("smoke",),
            variant="fork-lwip",
        )
        merged = compose_defconfig(sample, lwip_cell, cfg)
        self.assertIn("CONFIG_LIBLWIP=y", merged)
        self.assertIn("CONFIG_LWIP_NUM_TCPCON=2048", merged)
        self.assertNotIn("CONFIG_LIBNETKRAFT=y", merged)

        netkraft_cell = MatrixCell(
            sample="micro-httpd",
            env_spec="qemu:msi",
            vcpus=1,
            queues=1,
            suites=("smoke",),
            variant="staging-netkraft",
        )
        merged = compose_defconfig(sample, netkraft_cell, cfg)
        self.assertIn("CONFIG_LIBNETKRAFT=y", merged)
        self.assertIn("CONFIG_LIBNETKRAFT_SERVE_LIMITS=y", merged)
        self.assertNotIn("CONFIG_LIBLWIP=y", merged)

    def test_unknown_variant_raises(self) -> None:
        from nktest.builder import variant_spec

        sample = load_sample("micro-httpd", REPO_ROOT)
        cell = MatrixCell(
            sample="micro-httpd",
            env_spec="qemu",
            vcpus=1,
            queues=1,
            suites=("smoke",),
            variant="does-not-exist",
        )
        with self.assertRaises(RuntimeError):
            variant_spec(sample, cell)

    def test_linux_variant_is_host_build_and_matrix_exists(self) -> None:
        from nktest.builder import _build_variant_host_binary
        from nktest.config import load_matrix_file

        sample = load_sample("micro-httpd", REPO_ROOT)
        self.assertEqual(sample.variants["linux-gcc"]["build"], "host")
        self.assertEqual(sample.variants["fork-lwip"]["build"], "unikernel")

        cell = MatrixCell(
            sample="micro-httpd",
            env_spec="linux:msi",
            vcpus=1,
            queues=1,
            suites=("smoke",),
            variant="linux-gcc",
        )
        with tempfile.TemporaryDirectory() as td:
            artifact = _build_variant_host_binary(sample, cell, Path(td) / "build.log")
            self.assertTrue(artifact.kernel_path.is_file())
            self.assertIn("micro_httpd", artifact.kernel_path.name)

        m = load_matrix_file(
            REPO_ROOT / "tools" / "nktest" / "matrices" / "micro-httpd-linux-msi.toml"
        )
        self.assertEqual(m["envs"], ["linux:msi"])
        self.assertEqual(m["variants"], ["linux-gcc"])
        self.assertEqual(m["bench_paths"], ["/", "/user/42", "POST /user"])

    def test_parse_bench_entry(self) -> None:
        from nktest.workloads import parse_bench_entry

        self.assertEqual(
            parse_bench_entry("/user/42"), {"method": "GET", "path": "/user/42"}
        )
        self.assertEqual(
            parse_bench_entry("POST /user"), {"method": "POST", "path": "/user"}
        )
        for bad in ("", "user/42", "post /user", "POST user"):
            with self.assertRaises(ValueError):
                parse_bench_entry(bad)

    def test_micro_httpd_matrix_declares_bench_paths_and_preflight(self) -> None:
        from nktest.config import load_matrix_file

        m = load_matrix_file(
            REPO_ROOT / "tools" / "nktest" / "matrices" / "micro-httpd-msi.toml"
        )
        self.assertEqual(m["bench_paths"], ["/", "/user/42", "POST /user"])
        self.assertTrue(m["preflight_smoke"])
        self.assertEqual(m["variants"][0], "fork-netkraft")

    def test_remote_bench_script_compiles_and_reports_per_path(self) -> None:
        import contextlib
        import io
        import os
        import tempfile

        from nktest.drivers.qemu import _REMOTE_BENCH_PY

        compile(_REMOTE_BENCH_PY, "<remote-bench>", "exec")
        with tempfile.TemporaryDirectory() as td:
            fake_wrk = Path(td) / "fake-wrk"
            fake_wrk.write_text(
                "#!/bin/sh\n"
                'echo "Latency Distribution"\n'
                'echo "     50%  1.20ms"\n'
                'echo "     99%  3.40ms"\n'
                'echo "Requests/sec: 54321.00"\n',
                encoding="utf-8",
            )
            fake_wrk.chmod(0o755)
            env = {
                "RUN_DIR": td,
                "WRK_LOG": str(Path(td) / "wrk.log"),
                "BENCH_JSON": '[{"method": "GET", "path": "/u"}, {"method": "POST", "path": "/x"}]',
                "WRK_BIN": str(fake_wrk),
                "THREADS": "4",
                "CONNS": "64",
                "DUR": "15",
                "TARGET": "http://h:1",
                "SMOKE_ERR": "0",
            }
            old = os.environ.copy()
            os.environ.update(env)
            try:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    exec(_REMOTE_BENCH_PY, {})
                out = json.loads(buf.getvalue())
            finally:
                os.environ.clear()
                os.environ.update(old)
            lua = Path(td) / "bench-1.lua"
            self.assertTrue(lua.is_file())  # POST got a method script
            self.assertIn("wrk.method = 'POST'", lua.read_text(encoding="utf-8"))
        self.assertTrue(out["smoke_ok"])
        self.assertEqual(out["req_s"], 54321.0)  # first path is primary
        self.assertEqual([r["path"] for r in out["bench"]], ["/u", "POST /x"])
        self.assertEqual(out["bench"][1]["req_s"], 54321.0)
        self.assertEqual(out["bench"][0]["p50_ms"], 1.2)
        self.assertTrue(
            out["bench"][0]["health_after"]
        )  # no HEALTH_URL -> probe skipped
        self.assertEqual(out["bench"][0]["server_busy_pct"], -1.0)  # no SERVER_PID

    def _run_remote_bench(self, env: dict[str, str], td: str) -> dict:
        import contextlib
        import io
        import os

        from nktest.workloads import remote_bench_script

        base = {
            "RUN_DIR": td,
            "WRK_LOG": str(Path(td) / "wrk.log"),
            "THREADS": "4",
            "CONNS": "64",
            "DUR": "1",
            "SMOKE_ERR": "0",
        }
        base.update(env)
        old = os.environ.copy()
        os.environ.clear()
        os.environ.update(base)
        try:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                exec(remote_bench_script(), {})
            return json.loads(buf.getvalue())
        finally:
            os.environ.clear()
            os.environ.update(old)

    def test_remote_bench_dead_target_detected(self) -> None:
        # wrk "completes" but the target is gone: every probe fails at
        # 0 req/s. Must fail the cell, not record 0 as a number.
        with tempfile.TemporaryDirectory() as td:
            out = self._run_remote_bench(
                {
                    "BENCH_JSON": '[{"method": "GET", "path": "/"}]',
                    "WRK_BIN": "/bin/false",
                    "TARGET": "http://h:1",
                    "HEALTH_URL": "http://127.0.0.1:1/health",
                    "HEALTH_EXPECT": "200",
                },
                td,
            )
        self.assertFalse(out["smoke_ok"])
        self.assertIn("target dead during bench", out["error"])
        self.assertEqual(out["probe_fail"], 1)

    def test_remote_bench_low_busy_anomaly_detected(self) -> None:
        import os

        # Fake wrk reports throughput, target stays up, but the sampled
        # server never leaves idle: expected-vs-real resources mismatch.
        with tempfile.TemporaryDirectory() as td:
            fake_wrk = Path(td) / "fake-wrk"
            fake_wrk.write_text(
                "#!/bin/sh\nsleep 0.3\necho 'Requests/sec: 1234.50'\n", encoding="utf-8"
            )
            fake_wrk.chmod(0o755)
            out = self._run_remote_bench(
                {
                    "BENCH_JSON": '[{"method": "GET", "path": "/"}]',
                    "WRK_BIN": str(fake_wrk),
                    "TARGET": "http://h:1",
                    "SERVER_PID": str(os.getpid()),
                    "EXPECT_BUSY_MIN": "50",
                },
                td,
            )
        self.assertFalse(out["smoke_ok"])
        self.assertIn("load anomaly", out["error"])
        self.assertLess(out["server_busy_pct"], 50.0)
        self.assertGreaterEqual(out["server_busy_pct"], 0.0)

    def test_remote_bench_remote_sampling_via_stat_cmd(self) -> None:
        # The generator runs on another machine: busy% comes from
        # SERVER_STAT_CMD (an ssh cat of the server's stat file), and
        # the smoke suite runs locally through SMOKE_PROBES. A frozen
        # stat fixture means zero CPU delta.
        with tempfile.TemporaryDirectory() as td:
            stat = Path(td) / "stat"
            stat.write_text(
                "42 (qemu-system-x86) S 1 42 0 0 -1 0 0 0 0 0 100 50 0 0 "
                "1 2 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
                encoding="utf-8",
            )
            fake_wrk = Path(td) / "fake-wrk"
            fake_wrk.write_text(
                "#!/bin/sh\necho 'Requests/sec: 1234.50'\n", encoding="utf-8"
            )
            fake_wrk.chmod(0o755)
            out = self._run_remote_bench(
                {
                    "BENCH_JSON": '[{"method": "GET", "path": "/"}]',
                    "WRK_BIN": str(fake_wrk),
                    "TARGET": "http://h:1",
                    "SERVER_STAT_CMD": f"cat {stat}",
                    "EXPECT_BUSY_MIN": "0",
                    "SMOKE_PROBES": "2",
                },
                td,
            )
        self.assertTrue(out["smoke_ok"])  # SMOKE_ERR 0, probes pass
        self.assertEqual(out["bench"][0]["server_busy_pct"], 0.0)
        self.assertEqual(out["req_s"], 1234.5)

    def test_load_env_config_remote_generator_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "env.toml"
            cfg_path.write_text(
                "[hosts.gen]\n"
                'ssh_target = "gen"\n'
                'bench_from = "local"\n'
                'bench_bind = "192.168.2.119"\n',
                encoding="utf-8",
            )
            cfg = load_env_config(cfg_path)
        host = cfg.hosts["gen"]
        self.assertEqual(host.bench_from, "local")
        self.assertEqual(host.bench_bind, "192.168.2.119")
        self.assertEqual(host.bench_dial, "")

    def test_expand_matrix_resume_skips_passed(self) -> None:
        cfg = load_env_config(NKTEST_ROOT / "env.example.toml")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            write_reports(
                tmp_dir,
                "prev-run",
                [
                    CellResult(
                        cell_id="nginx__qemu__v1_q1",
                        sample="nginx",
                        env="qemu",
                        vcpus=1,
                        queues=1,
                        instance_type="",
                        status="PASS",
                        duration_s=1.2,
                    ),
                    CellResult(
                        cell_id="nginx__qemu__v2_q2",
                        sample="nginx",
                        env="qemu",
                        vcpus=2,
                        queues=2,
                        instance_type="",
                        status="FAIL",
                        duration_s=2.3,
                        error="timeout",
                    ),
                ],
                skipped=[],
            )
            plan = expand_matrix(
                samples=["nginx"],
                envs=["qemu"],
                vcpus_list=[1, 2],
                queues_list=[1, 2],
                suites=["smoke"],
                env_cfg=cfg,
                resume_dir=tmp_dir,
            )
            ids = [c.cell_id for c in plan.cells]
            self.assertNotIn("nginx__qemu__v1_q1", ids)
            self.assertIn("nginx__qemu__v2_q2", ids)
            self.assertEqual(plan.skipped_passed, ["nginx__qemu__v1_q1"])

    def test_compose_defconfig_injects_env_and_smp_and_queues(self) -> None:
        cfg = load_env_config(NKTEST_ROOT / "env.example.toml")
        sample = load_sample("nginx", REPO_ROOT)
        cell = MatrixCell(
            sample="nginx",
            env_spec="gcp",
            vcpus=4,
            queues=4,
            suites=("smoke",),
            instance_type="c3-standard-4",
        )
        merged = compose_defconfig(sample, cell, cfg)
        self.assertIn("CONFIG_LIBGVE=y", merged)
        self.assertIn("CONFIG_UKPLAT_CPU_MAXCOUNT=4", merged)
        self.assertIn("CONFIG_HAVE_SMP=y", merged)
        self.assertIn("CONFIG_LIBUKNETDEV_MAXNBQUEUES=4", merged)
        self.assertIn("CONFIG_LIBGVE_MAX_QUEUES=4", merged)

    def test_qemu_cmd_enables_multiqueue_vectors(self) -> None:
        sample = load_sample("nginx", REPO_ROOT)
        cell = MatrixCell(
            sample="nginx", env_spec="qemu:msi", vcpus=4, queues=4, suites=("smoke",)
        )
        cmd = _build_qemu_cmd(
            kernel_path="/tmp/kernel",
            initrd_path=None,
            sample=sample,
            cell=cell,
            accel="kvm",
            netdev_arg="tap,id=net0,ifname=tap0,script=no,downscript=no,queues=4",
            mac="52:54:00:12:34:56",
        )
        self.assertIn("-smp", cmd)
        self.assertIn("4", cmd)
        self.assertTrue(any("mq=on,vectors=10" in arg for arg in cmd))

    def test_parse_wrk_output_and_serial_analysis(self) -> None:
        wrk_sample = """Running 15s test @ http://127.0.0.1:8080/
  4 threads and 64 connections
  Latency Distribution
     50%    1.25ms
     75%    2.10ms
     90%    3.40ms
     99%  850.00us
  150000 requests in 15.00s, 30.00MB read
  Socket errors: connect 0, read 1, write 0, timeout 2
  Non-2xx or 3xx responses: 3
Requests/sec:  10000.50
"""
        parsed = parse_wrk_output(wrk_sample)
        self.assertAlmostEqual(parsed["req_s"], 10000.5)
        self.assertAlmostEqual(parsed["p50_ms"], 1.25)
        self.assertAlmostEqual(parsed["p99_ms"], 0.85)
        self.assertEqual(parsed["non2xx"], 3)
        self.assertEqual(parsed["socket_errors"], 3)

        serial = """Booting Unikraft...
NETKRAFT STATS s0(cpu=0 rx=10) http_ok=500
NETKRAFT STATS s1(cpu=1 rx=12) http_ok=510
lockstat: ukallocbbuddy b->lock acq=100 failed=0
"""
        info = analyze_serial_log(serial)
        self.assertFalse(info["guest_panic"])
        self.assertEqual(info["shards_seen"], [0, 1])
        self.assertEqual(info["lock_failures"], {})

    def test_cloud_client_script_contains_result_marker(self) -> None:
        sample = load_sample("nginx", REPO_ROOT)
        script = render_cloud_client_script(
            "10.150.0.10", 80, sample, ("smoke", "bench")
        )
        self.assertIn("NKTEST_RESULT_JSON:", script)
        self.assertIn('SMOKE_ERR="$SMOKE_ERR" python3', script)

    def test_cli_list_and_dry_run(self) -> None:
        cli = str(NKTEST_ROOT / "nktest.py")
        res_list = subprocess.run(
            [sys.executable, cli, "list", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        list_data = json.loads(res_list.stdout)
        self.assertGreaterEqual(len(list_data["samples"]), 1)

        res_dry = subprocess.run(
            [
                sys.executable,
                cli,
                "run",
                "--config",
                str(NKTEST_ROOT / "env.example.toml"),
                "--matrix",
                str(NKTEST_ROOT / "matrices" / "scaling-qemu-msi.toml"),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        dry_data = json.loads(res_dry.stdout)
        self.assertTrue(dry_data["dry_run"])
        self.assertEqual(dry_data["cell_count"], 6)
        self.assertEqual(dry_data["estimated_cost_usd"], 0.0)


if __name__ == "__main__":
    unittest.main()
