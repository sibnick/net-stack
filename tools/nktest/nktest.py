#!/usr/bin/env python3
"""nktest: agent-oriented multi-environment test and benchmark runner for NetKraft."""

from __future__ import annotations

import argparse
import datetime
import json
import shutil
import sys
import time
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from nktest.builder import build_cell
from nktest.config import (
    DEFAULT_USER_CONFIG,
    NKTEST_DIR,
    REPO_ROOT,
    discover_samples,
    load_env_config,
    load_matrix_file,
    load_sample,
)
from nktest.drivers import Driver, RunOptions
from nktest.drivers.ec2 import Ec2Driver
from nktest.drivers.gcp import GcpDriver
from nktest.drivers.host import HostDriver
from nktest.drivers.host_xdp import HostXdpDriver
from nktest.drivers.linux import LinuxDriver
from nktest.drivers.linux_qemu import LinuxQemuDriver
from nktest.drivers.qemu import QemuDriver
from nktest.planner import expand_matrix
from nktest.reporter import (
    CellResult,
    analyze_serial_log,
    export_to_fossil_uv,
    write_reports,
)


DRIVERS: dict[str, Driver] = {
    "host": HostDriver(),
    "host-xdp": HostXdpDriver(),
    "qemu": QemuDriver(),
    "ec2": Ec2Driver(),
    "gcp": GcpDriver(),
    "linux": LinuxDriver(),
    "linux-qemu": LinuxQemuDriver(),
}


def _csv_str(val: str) -> list[str]:
    return [x.strip() for x in val.split(",") if x.strip()]


def _csv_int(val: str) -> list[int]:
    return [int(x.strip()) for x in val.split(",") if x.strip()]


def cmd_list(args: argparse.Namespace) -> int:
    samples = discover_samples(REPO_ROOT)
    rows = [
        {
            "name": s.name,
            "kind": s.kind,
            "guest_port": s.guest_port,
            "embed_initrd": s.embed_initrd,
            "health_path": s.health_path,
            "supported_envs": s.supported_envs,
        }
        for s in samples
    ]
    if args.json:
        print(json.dumps({"samples": rows}, indent=2))
    else:
        print(f"{'SAMPLE':<18} {'KIND':<11} {'PORT':<6} {'INITRD':<9} {'ENVS'}")
        for r in rows:
            initrd = "embedded" if r["embed_initrd"] else "external"
            print(
                f"{r['name']:<18} {r['kind']:<11} {r['guest_port']:<6} "
                f"{initrd:<9} {','.join(r['supported_envs'])}"
            )
    return 0


def cmd_init_config(args: argparse.Namespace) -> int:
    dest = Path(args.path) if args.path else DEFAULT_USER_CONFIG
    if dest.exists() and not args.force:
        print(
            f"Config already exists at {dest}. Pass --force to overwrite.",
            file=sys.stderr,
        )
        return 1
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(NKTEST_DIR / "env.example.toml", dest)
    print(f"Created config template at {dest}")
    return 0


def cmd_gc(args: argparse.Namespace) -> int:
    env_cfg = load_env_config(Path(args.config) if args.config else None)
    targets = _csv_str(args.env) if args.env else ["qemu", "ec2", "gcp"]
    all_actions: list[str] = []
    for name in targets:
        drv = DRIVERS.get(name)
        if drv is None:
            print(f"Unknown env for gc: {name}", file=sys.stderr)
            return 2
        all_actions.extend(
            drv.gc(env_cfg, max_age_minutes=args.max_age, dry_run=args.dry_run)
        )
    print(json.dumps({"dry_run": args.dry_run, "actions": all_actions}, indent=2))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    env_cfg = load_env_config(Path(args.config) if args.config else None)

    samples: list[str] = []
    envs: list[str] = []
    vcpus: list[int] = [1]
    queues: list[int] = [1]
    suites: list[str] = ["smoke"]
    runtime_mode = args.runtime_mode
    allow_q_gt_v = args.allow_queues_gt_vcpus
    bench_conns = args.conns
    bench_dur = args.duration
    bench_threads = args.threads
    variants: list[str] = []
    bench_paths: list[str] = []
    preflight = args.preflight_smoke
    min_busy_pct = 50.0
    functional_cfg: dict[str, object] = {}
    netem_delay_ms = 0.0
    netem_loss_pct = 0.0
    cc_algo = ""
    ring_kb = 0

    if args.matrix:
        m = load_matrix_file(Path(args.matrix))
        samples = list(m.get("samples", samples))
        envs = list(m.get("envs", envs))
        vcpus = [int(x) for x in m.get("vcpus", vcpus)]
        queues = [int(x) for x in m.get("queues", queues)]
        suites = list(m.get("suites", suites))
        runtime_mode = m.get("runtime_mode", runtime_mode)
        allow_q_gt_v = bool(m.get("allow_queues_gt_vcpus", allow_q_gt_v))
        # CLI flags win over matrix values; None means "not given".
        bench_conns = args.conns if args.conns is not None else int(m.get("conns", 64))
        bench_dur = (
            args.duration if args.duration is not None else int(m.get("duration", 15))
        )
        bench_threads = (
            args.threads if args.threads is not None else int(m.get("threads", 4))
        )
        variants = [str(v) for v in m.get("variants", variants)]
        bench_paths = [str(p) for p in m.get("bench_paths", bench_paths)]
        preflight = bool(m.get("preflight_smoke", preflight))
        min_busy_pct = float(m.get("min_server_busy_pct", 50.0))
        functional_cfg = dict(m.get("functional", {}))
        netem_delay_ms = float(m.get("netem_delay_ms", netem_delay_ms))
        netem_loss_pct = float(m.get("netem_loss_pct", netem_loss_pct))
        cc_algo = str(m.get("cc_algo", cc_algo))
        ring_kb = int(m.get("ring_kb", ring_kb))

    if args.sample:
        samples = _csv_str(args.sample)
    if args.env:
        envs = _csv_str(args.env)
    if args.vcpus:
        vcpus = _csv_int(args.vcpus)
    if args.queues:
        queues = _csv_int(args.queues)
    if args.suite:
        suites = _csv_str(args.suite)
    if args.variants:
        variants = _csv_str(args.variants)
    if args.bench_paths:
        bench_paths = [p.strip() for p in args.bench_paths.split(",") if p.strip()]

    if not samples or not envs:
        print(
            "Specify --sample and --env, or pass --matrix <file.toml>.", file=sys.stderr
        )
        return 2

    resume_dir = Path(args.resume) if args.resume else None
    plan = expand_matrix(
        samples=samples,
        envs=envs,
        vcpus_list=vcpus,
        queues_list=queues,
        suites=suites,
        env_cfg=env_cfg,
        instance_type_override=args.instance_type,
        runtime_mode=runtime_mode,
        allow_queues_gt_vcpus=allow_q_gt_v,
        resume_dir=resume_dir,
        variants=variants or None,
    )

    if args.max_cost is not None and plan.estimated_cost_usd > args.max_cost:
        print(
            json.dumps(
                {
                    "error": "estimated_cost_exceeds_max_cost",
                    "estimated_cost_usd": plan.estimated_cost_usd,
                    "max_cost_usd": args.max_cost,
                    "cells": len(plan.cells),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 3

    if args.dry_run:
        preview = {
            "dry_run": True,
            "cell_count": len(plan.cells),
            "skipped_passed": plan.skipped_passed,
            "estimated_cost_usd": plan.estimated_cost_usd,
            "cells": [
                {
                    "cell_id": c.cell_id,
                    "sample": c.sample,
                    "variant": c.variant,
                    "env": c.env_spec,
                    "vcpus": c.vcpus,
                    "queues": c.queues,
                    "instance_type": c.instance_type,
                    "suites": list(c.suites),
                    "runtime_mode": c.runtime_mode,
                }
                for c in plan.cells
            ],
        }
        print(json.dumps(preview, indent=2))
        return 0

    run_id = args.run_id or datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y%m%d-%H%M%S"
    )
    run_dir = (
        Path(args.out_dir)
        if args.out_dir
        else (REPO_ROOT / "build" / "nktest" / run_id)
    )
    run_dir.mkdir(parents=True, exist_ok=True)

    opts = RunOptions(
        run_id=run_id,
        bench_conns=bench_conns or 64,
        bench_dur_s=bench_dur or 15,
        bench_threads=bench_threads or 4,
        min_server_busy_pct=min_busy_pct,
        timeout_s=args.timeout,
        bench_paths=bench_paths,
        functional_cfg=functional_cfg,
        netem_delay_ms=netem_delay_ms,
        netem_loss_pct=netem_loss_pct,
        cc_algo=cc_algo,
        ring_kb=ring_kb,
    )

    results: list[CellResult] = []
    for cell in plan.cells:
        t0 = time.monotonic()
        cell_dir = run_dir / cell.cell_id
        cell_dir.mkdir(parents=True, exist_ok=True)
        build_log = cell_dir / "build.log"
        serial_log_path = cell_dir / "serial.log"
        workload_log_path = cell_dir / "workload.log"

        try:
            sample = load_sample(cell.sample, REPO_ROOT)
        except Exception as exc:
            results.append(
                CellResult(
                    cell_id=cell.cell_id,
                    sample=cell.sample,
                    variant=cell.variant,
                    env=cell.env_spec,
                    vcpus=cell.vcpus,
                    queues=cell.queues,
                    instance_type=cell.instance_type,
                    status="ERROR",
                    duration_s=round(time.monotonic() - t0, 2),
                    error=str(exc),
                )
            )
            if args.fail_fast:
                break
            continue

        try:
            artifact = build_cell(
                sample, cell, env_cfg, build_log, no_cache=args.no_cache
            )
        except Exception as exc:
            results.append(
                CellResult(
                    cell_id=cell.cell_id,
                    sample=cell.sample,
                    variant=cell.variant,
                    env=cell.env_spec,
                    vcpus=cell.vcpus,
                    queues=cell.queues,
                    instance_type=cell.instance_type,
                    status="BUILD_ERR",
                    duration_s=round(time.monotonic() - t0, 2),
                    error=str(exc),
                    build_log=str(build_log),
                )
            )
            if args.fail_fast:
                break
            continue

        driver = DRIVERS[cell.driver_name]

        # Preflight gate: boot the freshly built kernel on the local
        # QEMU and pass smoke before paying the remote sync and bench
        # cost on msi. A kernel that cannot serve locally will not
        # serve remotely either.
        needs_preflight = (
            preflight
            and cell.driver_name == "qemu"
            and cell.host_alias is not None
            and ("bench" in cell.suites or "stress" in cell.suites)
        )
        if needs_preflight:
            pre_dir = cell_dir / "preflight"
            pre_dir.mkdir(parents=True, exist_ok=True)
            pre_cell = replace(cell, env_spec="qemu", suites=("smoke",))
            pre_error = ""
            try:
                pre_out, pre_serial = DRIVERS["qemu"].execute_cell(
                    pre_cell, sample, artifact, env_cfg, pre_dir, opts
                )
                (pre_dir / "serial.log").write_text(pre_serial, encoding="utf-8")
                if pre_out.error:
                    pre_error = pre_out.error
                elif not pre_out.smoke_ok:
                    pre_error = "local smoke check failed"
            except Exception as exc:
                pre_error = f"preflight error: {exc}"
            if pre_error:
                results.append(
                    CellResult(
                        cell_id=cell.cell_id,
                        sample=cell.sample,
                        variant=cell.variant,
                        env=cell.env_spec,
                        vcpus=cell.vcpus,
                        queues=cell.queues,
                        instance_type=cell.instance_type,
                        status="FAIL",
                        duration_s=round(time.monotonic() - t0, 2),
                        build_hash=artifact.build_hash,
                        build_cached=artifact.cached,
                        error=f"preflight smoke failed: {pre_error}",
                        serial_log=str(pre_dir / "serial.log"),
                        build_log=str(build_log),
                    )
                )
                if args.fail_fast:
                    break
                continue

        try:
            outcome, serial_text = driver.execute_cell(
                cell, sample, artifact, env_cfg, cell_dir, opts
            )
            serial_log_path.write_text(serial_text, encoding="utf-8")
            workload_log_path.write_text(outcome.raw_log, encoding="utf-8")

            ser_info = analyze_serial_log(serial_text)
            failed = (
                not outcome.smoke_ok
                or not outcome.functional_ok
                or bool(outcome.error)
                or outcome.non2xx > 0
                or outcome.socket_errors > 0
                or ser_info["guest_panic"]
            )
            status = (
                "PASS"
                if not failed
                else ("BOOT_TIMEOUT" if "timeout" in outcome.error.lower() else "FAIL")
            )
            results.append(
                CellResult(
                    cell_id=cell.cell_id,
                    sample=cell.sample,
                    variant=cell.variant,
                    env=cell.env_spec,
                    vcpus=cell.vcpus,
                    queues=cell.queues,
                    instance_type=cell.instance_type,
                    status=status,
                    duration_s=round(time.monotonic() - t0, 2),
                    build_hash=artifact.build_hash,
                    build_cached=artifact.cached,
                    smoke_ok=outcome.smoke_ok,
                    req_s=outcome.req_s,
                    p50_ms=outcome.p50_ms,
                    p99_ms=outcome.p99_ms,
                    non2xx=outcome.non2xx,
                    socket_errors=outcome.socket_errors,
                    guest_panic=ser_info["guest_panic"],
                    shards_seen=ser_info["shards_seen"],
                    lock_failures=ser_info["lock_failures"],
                    bench=list(outcome.bench),
                    functional=list(outcome.functional),
                    error=outcome.error,
                    serial_log=str(serial_log_path),
                    workload_log=str(workload_log_path),
                    build_log=str(build_log),
                    serial_tail=ser_info["serial_tail"],
                )
            )
        except Exception as exc:
            results.append(
                CellResult(
                    cell_id=cell.cell_id,
                    sample=cell.sample,
                    variant=cell.variant,
                    env=cell.env_spec,
                    vcpus=cell.vcpus,
                    queues=cell.queues,
                    instance_type=cell.instance_type,
                    status="ERROR",
                    duration_s=round(time.monotonic() - t0, 2),
                    build_hash=artifact.build_hash,
                    build_cached=artifact.cached,
                    error=str(exc),
                    build_log=str(build_log),
                )
            )

        if args.fail_fast and results[-1].status != "PASS":
            break

    json_path, md_path = write_reports(run_dir, run_id, results, plan.skipped_passed)
    if args.uv:
        export_to_fossil_uv(run_id, json_path, md_path)

    print(
        json.dumps(
            {
                "run_id": run_id,
                "summary_json": str(json_path),
                "summary_md": str(md_path),
                "passed": sum(1 for r in results if r.status == "PASS"),
                "failed": sum(1 for r in results if r.status != "PASS"),
            },
            indent=2,
        )
    )
    return 0 if all(r.status == "PASS" for r in results) else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nktest", description="Agent-oriented NetKraft matrix test runner."
    )
    sub = p.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser(
        "list", help="List available samples and detected manifests."
    )
    p_list.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_list.set_defaults(func=cmd_list)

    p_init = sub.add_parser(
        "init-config", help="Write ~/.config/nktest/env.toml from template."
    )
    p_init.add_argument("--path", default="", help="Custom destination path.")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing file.")
    p_init.set_defaults(func=cmd_init_config)

    p_gc = sub.add_parser("gc", help="Clean up orphaned nktest resources.")
    p_gc.add_argument("--env", default="", help="Comma-separated envs (qemu,ec2,gcp).")
    p_gc.add_argument("--config", default="", help="Path to env.toml.")
    p_gc.add_argument(
        "--max-age", type=int, default=60, help="Delete resources older than N minutes."
    )
    p_gc.add_argument(
        "--dry-run", action="store_true", help="List resources without deleting."
    )
    p_gc.set_defaults(func=cmd_gc)

    p_run = sub.add_parser("run", help="Build and run a test/benchmark matrix.")
    p_run.add_argument("--matrix", default="", help="Path to matrix TOML preset.")
    p_run.add_argument("--sample", default="", help="Comma-separated sample names.")
    p_run.add_argument(
        "--env",
        default="",
        help="Comma-separated envs (host, host:loopback, host:msi, qemu, qemu:msi, ec2, gcp).",
    )
    p_run.add_argument(
        "--vcpus", default="", help="Comma-separated vCPU counts (e.g. 1,2,4)."
    )
    p_run.add_argument(
        "--queues", default="", help="Comma-separated queue counts (e.g. 1,2,4)."
    )
    p_run.add_argument(
        "--suite", default="", help="Comma-separated suites (smoke,functional,bench,stress)."
    )
    p_run.add_argument(
        "--variants",
        default="",
        help="Comma-separated build variants from samples/<name>/variants.toml.",
    )
    p_run.add_argument(
        "--bench-paths",
        default="",
        help="Comma-separated wrk bench targets, e.g. '/,/user/42,POST /user'. Default: the sample health path.",
    )
    p_run.add_argument(
        "--preflight-smoke",
        action="store_true",
        help="Boot each remote QEMU kernel locally and pass smoke before syncing and benching.",
    )
    p_run.add_argument(
        "--instance-type", default="", help="Override cloud instance/machine type."
    )
    p_run.add_argument("--runtime-mode", choices=["inline", "ffm_mq"], default="inline")
    p_run.add_argument("--allow-queues-gt-vcpus", action="store_true")
    p_run.add_argument(
        "--conns",
        type=int,
        default=None,
        help="wrk connection count (overrides the matrix).",
    )
    p_run.add_argument(
        "--duration",
        type=int,
        default=None,
        help="wrk duration in seconds (overrides the matrix).",
    )
    p_run.add_argument(
        "--threads",
        type=int,
        default=None,
        help="wrk thread count (overrides the matrix).",
    )
    p_run.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Per-cell execution timeout in seconds.",
    )
    p_run.add_argument("--config", default="", help="Path to env.toml.")
    p_run.add_argument("--run-id", default="", help="Explicit run ID.")
    p_run.add_argument("--out-dir", default="", help="Custom output directory.")
    p_run.add_argument(
        "--resume", default="", help="Previous run directory to skip PASS cells."
    )
    p_run.add_argument(
        "--max-cost",
        type=float,
        default=None,
        help="Abort if estimated USD exceeds cap.",
    )
    p_run.add_argument("--no-cache", action="store_true", help="Force clean rebuild.")
    p_run.add_argument(
        "--fail-fast", action="store_true", help="Stop on first failing cell."
    )
    p_run.add_argument(
        "--dry-run", action="store_true", help="Print matrix and cost estimate only."
    )
    p_run.add_argument(
        "--uv", action="store_true", help="Archive reports to Fossil unversioned store."
    )
    p_run.set_defaults(func=cmd_run)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
