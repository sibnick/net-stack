"""Environment driver interface and registry."""

from __future__ import annotations

import json
import shlex
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from typing import Any

from ..builder import BuildArtifact
from ..config import EnvConfig, SampleSpec
from ..functional import run_functional_suite
from ..planner import MatrixCell
from ..workloads import WorkloadOutcome, build_functional_config, generator_bench


@dataclass
class RunOptions:
    run_id: str
    bench_conns: int = 64
    bench_dur_s: int = 15
    bench_threads: int = 4
    timeout_s: int = 600
    # Extra wrk targets for the bench suite. Entries are "/path" or
    # "METHOD /path". Empty means one wrk run against the sample
    # health path, matching the original behavior.
    bench_paths: list[str] = field(default_factory=list)
    # Expected minimum server CPU busy percent (of one core) during a
    # bench path, from the matrix key min_server_busy_pct. A saturated
    # bench cell must exceed it; below it the cell ran unloaded or the
    # bench never touched the server, so the number is not valid.
    min_server_busy_pct: float = 50.0
    functional_cfg: dict[str, Any] = field(default_factory=dict)
    netem_delay_ms: float = 0.0
    netem_loss_pct: float = 0.0
    cc_algo: str = ""
    ring_kb: int = 0


def generator_bench_cell(
    *,
    cell: MatrixCell,
    sample: SampleSpec,
    env_cfg: EnvConfig,
    cell_dir: Path,
    ssh_base: list[str],
    server_up: str,
    entries: list[dict[str, str]],
    do_bench: bool,
    conns: int,
    dur: int,
    dial: str,
    opts: RunOptions,
) -> None:
    """Bench a still-running remote VM from this machine.

    Shared flow for drivers with HostConfig.bench_from = "local".
    Parses the "NKTEST_SERVER_UP <port> <pid>" line the remote runner
    printed, runs wrk and the health probes here across the network,
    samples the VM's CPU over ssh, and writes result.json into
    cell_dir so the shared result parsing sees one shape for both
    bench_from modes.
    """
    port = 0
    qemu_pid = 0
    for line in server_up.splitlines():
        if line.startswith("NKTEST_SERVER_UP "):
            parts = line.split()
            port = int(parts[1])
            qemu_pid = int(parts[2]) if len(parts) > 2 else 0
    if port <= 0:
        result = {
            "smoke_ok": False,
            "error": "remote server did not report a forward port",
        }
    else:
        stat_cmd = " ".join(shlex.quote(part) for part in ssh_base)
        stat_cmd += f" {shlex.quote(f'cat /proc/{qemu_pid}/stat')}"
        target = f"http://{dial}:{port}"
        result = generator_bench(
            target=target,
            bench_entries=entries if do_bench else [],
            run_dir=cell_dir,
            wrk_bin=env_cfg.local_wrk_bin,
            threads=opts.bench_threads,
            conns=conns,
            dur_s=dur,
            health_url=target + sample.health_path,
            health_expect=sample.health_expect_status,
            expect_busy_min=opts.min_server_busy_pct,
            server_stat_cmd=stat_cmd,
            smoke_probes=5 if "smoke" in cell.suites else 0,
            timeout_s=max(dur * max(len(entries), 1) + 180, 300),
        )
        if "functional" in cell.suites:
            fcfg = build_functional_config(sample, opts.functional_cfg)
            func_ok, func_checks, _func_log = run_functional_suite(dial, port, fcfg)
            result["functional_ok"] = func_ok
            result["functional"] = func_checks
            if not func_ok and not result.get("error"):
                failed = [c["name"] for c in func_checks if c["status"] == "FAIL"]
                result["error"] = f"functional checks failed: {', '.join(failed)}"
    (cell_dir / "result.json").write_text(json.dumps(result), encoding="utf-8")


class Driver(ABC):
    """Uniform lifecycle driver for QEMU, EC2 ENA, and GCP gVNIC."""

    @abstractmethod
    def execute_cell(
        self,
        cell: MatrixCell,
        sample: SampleSpec,
        artifact: BuildArtifact,
        env_cfg: EnvConfig,
        cell_dir: Path,
        opts: RunOptions,
    ) -> tuple[WorkloadOutcome, str]:
        """Run one cell end-to-end and return (WorkloadOutcome, serial_log_text)."""

    @abstractmethod
    def gc(
        self, env_cfg: EnvConfig, max_age_minutes: int = 60, dry_run: bool = False
    ) -> list[str]:
        """Clean up orphaned resources older than max_age_minutes."""
