"""Matrix expansion, validation, cost estimation, and resume filtering."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .config import EnvConfig


# Rough hourly USD rates for cost estimation (--dry-run and --max-cost).
HOURLY_USD: dict[str, float] = {
    "c6a.large": 0.086,
    "c6a.xlarge": 0.173,
    "c6a.2xlarge": 0.346,
    "t3.micro": 0.010,
    "n2-standard-2": 0.097,
    "n2-standard-4": 0.194,
    "c3-standard-4": 0.209,
    "c3-standard-8": 0.418,
    "e2-standard-2": 0.067,
}


@dataclass(frozen=True)
class MatrixCell:
    sample: str
    env_spec: str  # e.g. "qemu", "qemu:msi", "ec2", "gcp"
    vcpus: int
    queues: int
    suites: tuple[str, ...]
    instance_type: str = ""
    runtime_mode: str = "inline"  # "inline" | "ffm_mq"
    variant: str = ""  # build variant from samples/<name>/variants.toml

    @property
    def driver_name(self) -> str:
        return self.env_spec.split(":", 1)[0]

    @property
    def host_alias(self) -> str | None:
        parts = self.env_spec.split(":", 1)
        return parts[1] if len(parts) == 2 and parts[1] else None

    @property
    def cell_id(self) -> str:
        env_slug = self.env_spec.replace(":", "-")
        sample_slug = (
            self.sample if not self.variant else f"{self.sample}-{self.variant}"
        )
        return f"{sample_slug}__{env_slug}__v{self.vcpus}_q{self.queues}"


@dataclass
class RunPlan:
    cells: list[MatrixCell] = field(default_factory=list)
    skipped_passed: list[str] = field(default_factory=list)
    estimated_cost_usd: float = 0.0


def resolve_instance_type(
    cell_driver: str, vcpus: int, env_cfg: EnvConfig, override: str = ""
) -> str:
    if override:
        return override
    if cell_driver == "ec2":
        return env_cfg.aws.instance_types.get(str(vcpus), "c6a.xlarge")
    if cell_driver == "gcp":
        return env_cfg.gcp.machine_types.get(str(vcpus), "c3-standard-4")
    return ""


def estimate_cell_cost_usd(cell: MatrixCell, env_cfg: EnvConfig) -> float:
    """Conservative cost estimate for one cell (~10 min cloud runtime)."""
    if cell.driver_name in {"qemu", "host", "host-xdp", "linux", "linux-qemu"}:
        return 0.0
    hours = 12.0 / 60.0
    target_rate = HOURLY_USD.get(cell.instance_type, 0.25)
    if cell.driver_name == "ec2":
        client_rate = HOURLY_USD.get(env_cfg.aws.client_instance_type, 0.09)
        return round((target_rate + client_rate) * hours + 0.005, 4)
    if cell.driver_name == "gcp":
        client_rate = HOURLY_USD.get(env_cfg.gcp.client_machine_type, 0.07)
        return round((target_rate + client_rate) * hours + 0.005, 4)
    return 0.0


def load_passed_cell_ids(resume_dir: Path) -> set[str]:
    summary_path = resume_dir / "summary.json"
    if not summary_path.is_file():
        raise FileNotFoundError(f"Cannot resume: {summary_path} not found")
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    return {
        row["cell_id"] for row in data.get("cells", []) if row.get("status") == "PASS"
    }


def expand_matrix(
    samples: list[str],
    envs: list[str],
    vcpus_list: list[int],
    queues_list: list[int],
    suites: list[str],
    env_cfg: EnvConfig,
    instance_type_override: str = "",
    runtime_mode: str = "inline",
    allow_queues_gt_vcpus: bool = False,
    resume_dir: Path | None = None,
    variants: list[str] | None = None,
) -> RunPlan:
    passed = load_passed_cell_ids(resume_dir) if resume_dir else set()
    plan = RunPlan()
    variant_list = variants if variants else [""]

    for sample in samples:
        for variant in variant_list:
            for env_spec in envs:
                driver_name = env_spec.split(":", 1)[0]
                if driver_name not in {
                    "host",
                    "host-xdp",
                    "qemu",
                    "ec2",
                    "gcp",
                    "linux",
                    "linux-qemu",
                }:
                    raise ValueError(f"Unsupported environment: {env_spec}")
                for vcpus in vcpus_list:
                    if vcpus < 1:
                        raise ValueError(f"vcpus must be >= 1, got {vcpus}")
                    for queues in queues_list:
                        if queues < 1:
                            raise ValueError(f"queues must be >= 1, got {queues}")
                        if not allow_queues_gt_vcpus and queues > vcpus:
                            continue
                        itype = resolve_instance_type(
                            driver_name, vcpus, env_cfg, instance_type_override
                        )
                        cell = MatrixCell(
                            sample=sample,
                            env_spec=env_spec,
                            vcpus=vcpus,
                            queues=queues,
                            suites=tuple(suites),
                            instance_type=itype,
                            runtime_mode=runtime_mode,
                            variant=variant,
                        )
                        if cell.cell_id in passed:
                            plan.skipped_passed.append(cell.cell_id)
                            continue
                        plan.cells.append(cell)
                        plan.estimated_cost_usd += estimate_cell_cost_usd(cell, env_cfg)

    plan.estimated_cost_usd = round(plan.estimated_cost_usd, 4)
    return plan
