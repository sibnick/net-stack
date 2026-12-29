"""Environment driver interface and registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from ..builder import BuildArtifact
from ..config import EnvConfig, SampleSpec
from ..planner import MatrixCell
from ..workloads import WorkloadOutcome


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
