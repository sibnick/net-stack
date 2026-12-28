"""Google Cloud (GCE gVNIC) driver with GCS image upload and ephemeral VMs."""

from __future__ import annotations

import datetime
import json
import re
import subprocess
import time
from pathlib import Path

from ..builder import BuildArtifact
from ..config import EnvConfig, GcpConfig, SampleSpec
from ..disk import create_bootable_disk, create_gcp_tarball
from ..planner import MatrixCell
from ..workloads import WorkloadOutcome, render_cloud_client_script
from . import Driver, RunOptions


RESULT_MARKER_RE = re.compile(r"NKTEST_RESULT_JSON:(\{.*\})")


def _gcloud(cmd: list[str], project: str, check: bool = True) -> str:
    full = ["gcloud", *cmd, "--project", project, "--quiet"]
    res = subprocess.run(full, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if check and res.returncode != 0:
        raise RuntimeError(f"gcloud failed ({res.returncode}): {' '.join(full)}\n{res.stderr.strip()}")
    return res.stdout.strip()


def _sanitize_gcp_name(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", raw.lower()).strip("-")
    if not slug or not slug[0].isalpha():
        slug = "nk-" + slug
    return slug[:60].rstrip("-")


class GcpDriver(Driver):
    """GCE gVNIC driver with ephemeral target + client VMs and guaranteed teardown."""

    def execute_cell(
        self,
        cell: MatrixCell,
        sample: SampleSpec,
        artifact: BuildArtifact,
        env_cfg: EnvConfig,
        cell_dir: Path,
        opts: RunOptions,
    ) -> tuple[WorkloadOutcome, str]:
        gcp = env_cfg.gcp
        if not gcp.project or not gcp.gcs_bucket:
            raise ValueError(
                "GCP config incomplete. Set [gcp] project and gcs_bucket in ~/.config/nktest/env.toml."
            )

        disk_raw = create_bootable_disk(
            artifact.kernel_path,
            cell_dir,
            initrd_path=artifact.initrd_path,
            kernel_args=sample.app_args,
            title=f"nktest {cell.cell_id}",
        )
        tar_path = create_gcp_tarball(disk_raw, cell_dir)

        stamp = f"{opts.run_id}-{cell.cell_id}"
        image_name = _sanitize_gcp_name(f"nktest-img-{stamp}")
        target_name = _sanitize_gcp_name(f"nktest-tgt-{stamp}")
        client_name = _sanitize_gcp_name(f"nktest-cli-{stamp}")
        run_label = _sanitize_gcp_name(opts.run_id)
        gcs_uri = f"gs://{gcp.gcs_bucket.strip('/')}/nktest/{opts.run_id}/{cell.cell_id}.tar.gz"

        image_created = False
        uploaded = False
        vms_created: list[str] = []
        serial_text = ""
        outcome = WorkloadOutcome()

        try:
            _gcloud(["storage", "cp", str(tar_path), gcs_uri], gcp.project)
            uploaded = True

            _gcloud(
                [
                    "compute",
                    "images",
                    "create",
                    image_name,
                    f"--source-uri={gcs_uri}",
                    "--guest-os-features=GVNIC",
                    f"--labels=nktest-managed=true,nktest-run={run_label}",
                ],
                gcp.project,
            )
            image_created = True

            nic_spec = (
                f"nic-type=GVNIC,subnet={gcp.subnet},"
                f"private-network-ip={gcp.target_private_ip}"
            )
            target_cmd = [
                "compute",
                "instances",
                "create",
                target_name,
                f"--zone={gcp.zone}",
                f"--machine-type={cell.instance_type}",
                f"--image={image_name}",
                f"--network-interface={nic_spec}",
                f"--labels=nktest-managed=true,nktest-run={run_label}",
                "--metadata=serial-port-enable=TRUE",
            ]
            if gcp.network_tags:
                target_cmd.append(f"--tags={','.join(gcp.network_tags)}")
            _gcloud(target_cmd, gcp.project)
            vms_created.append(target_name)

            startup_script = render_cloud_client_script(
                target_ip=gcp.target_private_ip,
                target_port=sample.guest_port,
                sample=sample,
                suites=cell.suites,
                bench_conns=opts.bench_conns,
                bench_dur_s=opts.bench_dur_s,
                bench_threads=opts.bench_threads,
                serve_http=False,
            )
            startup_file = cell_dir / "gcp_client_startup.sh"
            startup_file.write_text(startup_script, encoding="utf-8")

            client_nic = f"subnet={gcp.subnet},private-network-ip={gcp.client_private_ip}"
            client_cmd = [
                "compute",
                "instances",
                "create",
                client_name,
                f"--zone={gcp.zone}",
                f"--machine-type={gcp.client_machine_type}",
                f"--image-family={gcp.client_image_family}",
                f"--image-project={gcp.client_image_project}",
                f"--network-interface={client_nic}",
                f"--labels=nktest-managed=true,nktest-run={run_label}",
                f"--metadata-from-file=startup-script={startup_file}",
                "--metadata=serial-port-enable=TRUE",
            ]
            if gcp.network_tags:
                client_cmd.append(f"--tags={','.join(gcp.network_tags)}")
            _gcloud(client_cmd, gcp.project)
            vms_created.append(client_name)

            # Poll client serial output for NKTEST_RESULT_JSON marker (no public HTTP needed).
            deadline = time.monotonic() + opts.timeout_s
            client_log = ""
            result_data: dict[str, object] | None = None
            while time.monotonic() < deadline:
                client_log = _gcloud(
                    [
                        "compute",
                        "instances",
                        "get-serial-port-output",
                        client_name,
                        f"--zone={gcp.zone}",
                        "--port=1",
                    ],
                    gcp.project,
                    check=False,
                )
                m = RESULT_MARKER_RE.search(client_log)
                if m:
                    result_data = json.loads(m.group(1))
                    break
                time.sleep(5)

            if result_data is not None:
                outcome = WorkloadOutcome(
                    smoke_ok=bool(result_data.get("smoke_ok", False)),
                    req_s=float(result_data.get("req_s", 0.0)),
                    p50_ms=float(result_data.get("p50_ms", 0.0)),
                    p99_ms=float(result_data.get("p99_ms", 0.0)),
                    non2xx=int(result_data.get("non2xx", 0)),
                    socket_errors=int(result_data.get("socket_errors", 0)),
                    error=str(result_data.get("error", "")),
                    raw_log=client_log,
                )
            else:
                outcome = WorkloadOutcome(
                    smoke_ok=False,
                    error="GCP client run timed out before NKTEST_RESULT_JSON",
                    raw_log=client_log,
                )

            serial_text = _gcloud(
                [
                    "compute",
                    "instances",
                    "get-serial-port-output",
                    target_name,
                    f"--zone={gcp.zone}",
                    "--port=1",
                ],
                gcp.project,
                check=False,
            )
        finally:
            if vms_created:
                _gcloud(
                    ["compute", "instances", "delete", *vms_created, f"--zone={gcp.zone}"],
                    gcp.project,
                    check=False,
                )
            if image_created:
                _gcloud(["compute", "images", "delete", image_name], gcp.project, check=False)
            if uploaded:
                _gcloud(["storage", "rm", gcs_uri], gcp.project, check=False)

        return outcome, serial_text

    def gc(self, env_cfg: EnvConfig, max_age_minutes: int = 60, dry_run: bool = False) -> list[str]:
        gcp = env_cfg.gcp
        if not gcp.project:
            return []
        cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=max_age_minutes)
        actions: list[str] = []

        inst_out = _gcloud(
            [
                "compute",
                "instances",
                "list",
                "--filter=labels.nktest-managed=true",
                "--format=json",
            ],
            gcp.project,
            check=False,
        )
        if inst_out:
            for inst in json.loads(inst_out):
                ct = datetime.datetime.fromisoformat(inst["creationTimestamp"])
                if ct < cutoff:
                    zone = inst["zone"].rsplit("/", 1)[-1]
                    name = inst["name"]
                    actions.append(f"gcp: delete instance {name} ({zone})")
                    if not dry_run:
                        _gcloud(["compute", "instances", "delete", name, f"--zone={zone}"], gcp.project, check=False)

        img_out = _gcloud(
            [
                "compute",
                "images",
                "list",
                "--filter=labels.nktest-managed=true",
                "--format=json",
            ],
            gcp.project,
            check=False,
        )
        if img_out:
            for img in json.loads(img_out):
                ct = datetime.datetime.fromisoformat(img["creationTimestamp"])
                if ct < cutoff:
                    name = img["name"]
                    actions.append(f"gcp: delete image {name}")
                    if not dry_run:
                        _gcloud(["compute", "images", "delete", name], gcp.project, check=False)

        return actions
