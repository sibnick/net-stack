"""Unit tests for the unified E2E orchestrator (tools/e2e_run.py)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent
sys.path.insert(0, str(TOOLS_DIR))

import e2e_run  # noqa: E402


class E2eRunTests(unittest.TestCase):
    def test_tier_resolution_and_filtering(self) -> None:
        fast = [s.name for s in e2e_run.resolve_suites("fast")]
        full = [s.name for s in e2e_run.resolve_suites("full")]
        release = [s.name for s in e2e_run.resolve_suites("release")]

        self.assertEqual(len(fast), len(set(fast)))
        self.assertEqual(len(full), len(set(full)))
        self.assertEqual(len(release), len(set(release)))
        self.assertTrue(set(fast).issubset(set(full)))
        self.assertTrue(set(full).issubset(set(release)))
        self.assertIn("qemu-tap", release)
        self.assertNotIn("qemu-tap", full)

        only = [s.name for s in e2e_run.resolve_suites("fast", only_suites=["scapy", "nktest-unit"])]
        self.assertEqual(only, ["nktest-unit", "scapy"])

        skipped = [s.name for s in e2e_run.resolve_suites("fast", skip_suites=["tapnet", "scapy"])]
        self.assertNotIn("tapnet", skipped)
        self.assertNotIn("scapy", skipped)

        with self.assertRaises(ValueError):
            e2e_run.resolve_suites("bogus")
        with self.assertRaises(ValueError):
            e2e_run.resolve_suites("fast", only_suites=["does-not-exist"])
        with self.assertRaises(ValueError):
            e2e_run.resolve_suites("fast", skip_suites=["does-not-exist"])

    def test_parse_make_targets_against_repo_makefile(self) -> None:
        makefile = REPO_ROOT / "Makefile"
        targets = e2e_run.parse_make_targets(makefile)
        for name in ("test-qemu", "test-qemu-ipv6", "test-tapnet", "test-packetdrill", "test-scapy", "test-scapy-v6", "test-packetdrill-v6", "e2e-fast", "e2e-full", "e2e-release"):
            self.assertIn(name, targets)
            self.assertTrue(e2e_run.has_make_target(makefile, name))
        for absent in ("test-transport", "test-qemu-offload"):
            self.assertNotIn(absent, targets)
            self.assertFalse(e2e_run.has_make_target(makefile, absent))

    def test_detect_skip_reason(self) -> None:
        self.assertEqual(
            e2e_run.detect_skip_reason("SKIP test-tapnet: harness image not built\n"),
            "harness image not built",
        )
        self.assertEqual(e2e_run.detect_skip_reason("PASS tapnet\n"), "")

    def test_run_suite_skips_missing_target_without_spawn(self) -> None:
        spec = e2e_run.SuiteSpec(
            name="future-suite",
            category="qemu",
            tiers=("fast",),
            make_target="test-future-missing",
        )
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            makefile = out_dir / "Makefile"
            makefile.write_text("all:\n\t@true\n", encoding="utf-8")
            with mock.patch("e2e_run.subprocess.run") as run_mock:
                res = e2e_run.run_suite(
                    spec,
                    repo_root=REPO_ROOT,
                    out_dir=out_dir,
                    makefile_path=makefile,
                )
            run_mock.assert_not_called()
            self.assertEqual(res.status, "SKIP")
            self.assertIn("not yet defined", res.detail)

    def test_run_suite_classifies_skip_and_fail(self) -> None:
        spec = e2e_run.SuiteSpec(
            name="sample-suite",
            category="conformance",
            tiers=("fast",),
            make_target="test-sample",
        )
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            makefile = out_dir / "Makefile"
            makefile.write_text(".PHONY: test-sample\ntest-sample:\n\t@true\n", encoding="utf-8")

            skip_proc = subprocess.CompletedProcess(
                args=["make"], returncode=0, stdout="SKIP sample-suite: no podman\n"
            )
            with mock.patch("e2e_run.subprocess.run", return_value=skip_proc):
                res_skip = e2e_run.run_suite(
                    spec, repo_root=REPO_ROOT, out_dir=out_dir, makefile_path=makefile
                )
            self.assertEqual(res_skip.status, "SKIP")
            self.assertEqual(res_skip.detail, "no podman")

            fail_proc = subprocess.CompletedProcess(
                args=["make"], returncode=2, stdout="boom\nassertion failed\n"
            )
            with mock.patch("e2e_run.subprocess.run", return_value=fail_proc):
                res_fail = e2e_run.run_suite(
                    spec, repo_root=REPO_ROOT, out_dir=out_dir, makefile_path=makefile
                )
            self.assertEqual(res_fail.status, "FAIL")
            self.assertEqual(res_fail.exit_code, 2)
            self.assertEqual(res_fail.detail, "assertion failed")

            make_fail_proc = subprocess.CompletedProcess(
                args=["make"],
                returncode=2,
                stdout=(
                    "make[1]: Entering directory '/tmp/repo'\n"
                    "PASS packetdrill/handshake_options\n"
                    "FAIL packetdrill/close_race: packetdrill exited 1\n"
                    "make[1]: *** [Makefile:313: test-packetdrill] Error 1\n"
                    "make[1]: Leaving directory '/tmp/repo'\n"
                ),
            )
            with mock.patch("e2e_run.subprocess.run", return_value=make_fail_proc):
                res_make_fail = e2e_run.run_suite(
                    spec, repo_root=REPO_ROOT, out_dir=out_dir, makefile_path=makefile
                )
            self.assertEqual(res_make_fail.status, "FAIL")
            self.assertEqual(
                res_make_fail.detail, "FAIL packetdrill/close_race: packetdrill exited 1"
            )

    def test_load_nktest_subchecks_and_write_reports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            nk_dir = out_dir / "nktest-micro-httpd"
            nk_dir.mkdir(parents=True)
            (nk_dir / "summary.json").write_text(
                json.dumps(
                    {
                        "cells": [
                            {
                                "cell_id": "micro-httpd__qemu__v1_q1",
                                "status": "PASS",
                                "duration_s": 4.2,
                                "functional": [
                                    {
                                        "name": "keep_alive_reuse",
                                        "status": "PASS",
                                        "duration_ms": 1.5,
                                        "detail": "60 requests",
                                    },
                                    {
                                        "name": "large_download_sha256",
                                        "status": "SKIP",
                                        "duration_ms": 0.0,
                                        "detail": "no download_path configured",
                                    },
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            subchecks = e2e_run.load_nktest_subchecks(nk_dir)
            self.assertEqual(len(subchecks), 2)
            self.assertEqual(subchecks[0]["name"], "micro-httpd__qemu__v1_q1::keep_alive_reuse")

            results = [
                e2e_run.SuiteResult(
                    name="nktest-micro-httpd",
                    category="nktest",
                    status="PASS",
                    duration_s=4.2,
                    exit_code=0,
                    command=["python3"],
                    log_file=str(out_dir / "nk.log"),
                    subchecks=subchecks,
                ),
                e2e_run.SuiteResult(
                    name="tapnet",
                    category="conformance",
                    status="SKIP",
                    duration_s=0.0,
                    exit_code=0,
                    command=["make", "test-tapnet"],
                    log_file=str(out_dir / "tap.log"),
                    detail="harness image missing",
                ),
                e2e_run.SuiteResult(
                    name="qemu-gate",
                    category="qemu",
                    status="FAIL",
                    duration_s=1.1,
                    exit_code=2,
                    command=["make", "test-qemu"],
                    log_file=str(out_dir / "qemu.log"),
                    detail="timeout waiting for ARP",
                ),
            ]
            json_path, junit_path, md_path = e2e_run.write_reports(
                out_dir, "run-1", "fast", "ultra", results
            )
            summary = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(summary["total"], 3)
            self.assertEqual(summary["passed"], 1)
            self.assertEqual(summary["skipped"], 1)
            self.assertEqual(summary["failed"], 1)

            tree = ET.parse(junit_path)
            ts = tree.getroot().find("testsuite")
            self.assertIsNotNone(ts)
            assert ts is not None
            self.assertEqual(ts.get("tests"), "4")
            self.assertEqual(ts.get("skipped"), "2")
            self.assertEqual(ts.get("failures"), "1")
            self.assertEqual(len(ts.findall(".//skipped")), 2)
            self.assertEqual(len(ts.findall(".//failure")), 1)

            md = md_path.read_text(encoding="utf-8")
            self.assertIn("## Failures", md)
            self.assertIn("timeout waiting for ARP", md)

    def test_upload_to_fossil_uv_args(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            p_json = out_dir / "summary.json"
            p_xml = out_dir / "junit.xml"
            p_md = out_dir / "summary.md"
            for p in (p_json, p_xml, p_md):
                p.write_text("x", encoding="utf-8")
            with mock.patch("e2e_run.subprocess.run") as run_mock:
                e2e_run.upload_to_fossil_uv("2026-12-30", "r123", p_json, p_xml, p_md)
            calls = [c.args[0] for c in run_mock.call_args_list]
            self.assertEqual(
                calls,
                [
                    ["fossil", "uv", "add", str(p_json), "--as", "reports/e2e/2026-12-30/r123/summary.json"],
                    ["fossil", "uv", "add", str(p_xml), "--as", "reports/e2e/2026-12-30/r123/junit.xml"],
                    ["fossil", "uv", "add", str(p_md), "--as", "reports/e2e/2026-12-30/r123/summary.md"],
                ],
            )

    def test_cli_list_and_dry_run(self) -> None:
        cli = str(TOOLS_DIR / "e2e_run.py")
        res_list = subprocess.run(
            [sys.executable, cli, "--list", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        list_data = json.loads(res_list.stdout)
        self.assertGreaterEqual(len(list_data["suites"]), 15)

        res_dry = subprocess.run(
            [sys.executable, cli, "--tier", "fast", "--dry-run"],
            capture_output=True,
            text=True,
            check=True,
        )
        dry_data = json.loads(res_dry.stdout)
        self.assertTrue(dry_data["dry_run"])
        self.assertEqual(dry_data["tier"], "fast")
        self.assertEqual(dry_data["nktest_env"], "qemu")
        self.assertGreaterEqual(dry_data["suite_count"], 5)


if __name__ == "__main__":
    unittest.main()
