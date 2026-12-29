"""AWS EC2 ENA driver using EBS Direct snapshots and ephemeral target/client VMs."""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from ..builder import BuildArtifact
from ..config import AwsConfig, EnvConfig, SampleSpec
from ..disk import create_bootable_disk
from ..planner import MatrixCell
from ..workloads import WorkloadOutcome, render_cloud_client_script
from . import Driver, RunOptions


EBS_BLOCK_SIZE = 524288  # 512 KiB


def _aws(cmd: list[str], region: str, check: bool = True) -> str:
    full = ["aws", *cmd, "--region", region, "--output", "json"]
    res = subprocess.run(full, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if check and res.returncode != 0:
        raise RuntimeError(f"AWS CLI failed ({res.returncode}): {' '.join(full)}\n{res.stderr.strip()}")
    return res.stdout.strip()


def _upload_ebs_snapshot(disk_raw: Path, work_dir: Path, region: str, run_id: str, cell_id: str) -> str:
    tag_spec = (
        f"ResourceType=snapshot,Tags=["
        f"{{Key=nktest-managed,Value=true}},{{Key=nktest-run,Value={run_id}}},"
        f"{{Key=Name,Value=nktest-{cell_id}}}]"
    )
    out = _aws(
        [
            "ebs",
            "start-snapshot",
            "--volume-size",
            "1",
            "--description",
            f"nktest-{run_id}-{cell_id}",
            "--tags",
            f"Key=nktest-managed,Value=true",
            f"Key=nktest-run,Value={run_id}",
        ],
        region,
    )
    snapshot_id = json.loads(out)["SnapshotId"]

    disk_size = disk_raw.stat().st_size
    num_blocks = (disk_size + EBS_BLOCK_SIZE - 1) // EBS_BLOCK_SIZE
    changed = 0
    with open(disk_raw, "rb") as fh:
        for idx in range(num_blocks):
            fh.seek(idx * EBS_BLOCK_SIZE)
            data = fh.read(EBS_BLOCK_SIZE)
            if not data:
                break
            if len(data) < EBS_BLOCK_SIZE:
                data = data.ljust(EBS_BLOCK_SIZE, b"\0")
            if not any(data):
                continue
            csum = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
            blk = work_dir / f"blk_{idx}.bin"
            blk.write_bytes(data)
            try:
                _aws(
                    [
                        "ebs",
                        "put-snapshot-block",
                        "--snapshot-id",
                        snapshot_id,
                        "--block-index",
                        str(idx),
                        "--block-data",
                        str(blk),
                        "--data-length",
                        str(EBS_BLOCK_SIZE),
                        "--checksum",
                        csum,
                        "--checksum-algorithm",
                        "SHA256",
                    ],
                    region,
                )
            finally:
                if blk.exists():
                    blk.unlink()
            changed += 1

    _aws(
        [
            "ebs",
            "complete-snapshot",
            "--snapshot-id",
            snapshot_id,
            "--changed-blocks-count",
            str(changed),
        ],
        region,
    )
    for _ in range(90):
        st = json.loads(_aws(["ec2", "describe-snapshots", "--snapshot-ids", snapshot_id], region))
        state = st["Snapshots"][0]["State"]
        if state == "completed":
            return snapshot_id
        if state == "error":
            raise RuntimeError(f"EBS snapshot {snapshot_id} entered error state")
        time.sleep(2)
    raise RuntimeError(f"Timed out waiting for snapshot {snapshot_id}")


def _register_ami(snapshot_id: str, region: str, run_id: str, cell_id: str) -> str:
    name = f"nktest-{run_id}-{cell_id}-{int(time.time())}"[:120]
    bdm = json.dumps(
        [
            {
                "DeviceName": "/dev/xvda",
                "Ebs": {
                    "SnapshotId": snapshot_id,
                    "VolumeSize": 1,
                    "DeleteOnTermination": True,
                    "VolumeType": "gp3",
                },
            }
        ]
    )
    out = _aws(
        [
            "ec2",
            "register-image",
            "--name",
            name,
            "--architecture",
            "x86_64",
            "--virtualization-type",
            "hvm",
            "--ena-support",
            "--root-device-name",
            "/dev/xvda",
            "--block-device-mappings",
            bdm,
        ],
        region,
    )
    ami_id = json.loads(out)["ImageId"]
    _aws(
        [
            "ec2",
            "create-tags",
            "--resources",
            ami_id,
            "--tags",
            "Key=nktest-managed,Value=true",
            f"Key=nktest-run,Value={run_id}",
        ],
        region,
    )
    return ami_id


def _launch_instance(
    ami_id: str,
    instance_type: str,
    private_ip: str,
    name: str,
    aws_cfg: AwsConfig,
    run_id: str,
    user_data_file: Path | None = None,
) -> tuple[str, str]:
    cmd = [
        "ec2",
        "run-instances",
        "--image-id",
        ami_id,
        "--instance-type",
        instance_type,
        "--subnet-id",
        aws_cfg.subnet_id,
        "--security-group-ids",
        aws_cfg.security_group_id,
        "--private-ip-address",
        private_ip,
        "--associate-public-ip-address",
        "--tag-specifications",
        f"ResourceType=instance,Tags=[{{Key=Name,Value={name}}},{{Key=nktest-managed,Value=true}},{{Key=nktest-run,Value={run_id}}}]",
    ]
    if user_data_file is not None:
        cmd.extend(["--user-data", f"file://{user_data_file}"])
    out = _aws(cmd, aws_cfg.region)
    iid = json.loads(out)["Instances"][0]["InstanceId"]

    for _ in range(60):
        desc = json.loads(_aws(["ec2", "describe-instances", "--instance-ids", iid], aws_cfg.region))
        inst = desc["Reservations"][0]["Instances"][0]
        if inst["State"]["Name"] == "running":
            return iid, inst.get("PublicIpAddress", "")
        time.sleep(2)
    return iid, ""


def _fetch_http(url: str, timeout: int = 5) -> str:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except Exception:
        return ""


class Ec2Driver(Driver):
    """AWS EC2 ENA driver with ephemeral target + client VMs and guaranteed cleanup."""

    def execute_cell(
        self,
        cell: MatrixCell,
        sample: SampleSpec,
        artifact: BuildArtifact,
        env_cfg: EnvConfig,
        cell_dir: Path,
        opts: RunOptions,
    ) -> tuple[WorkloadOutcome, str]:
        aws_cfg = env_cfg.aws
        if not aws_cfg.subnet_id or not aws_cfg.security_group_id or not aws_cfg.client_ami:
            raise ValueError(
                "AWS EC2 config incomplete. Set [aws] subnet_id, security_group_id, and client_ami in ~/.config/nktest/env.toml."
            )

        disk_raw = create_bootable_disk(
            artifact.kernel_path,
            cell_dir,
            initrd_path=artifact.initrd_path,
            kernel_args=sample.app_args,
            title=f"nktest {cell.cell_id}",
        )
        snapshot_id = ""
        ami_id = ""
        instance_ids: list[str] = []
        serial_text = ""
        outcome = WorkloadOutcome()

        try:
            snapshot_id = _upload_ebs_snapshot(disk_raw, cell_dir, aws_cfg.region, opts.run_id, cell.cell_id)
            ami_id = _register_ami(snapshot_id, aws_cfg.region, opts.run_id, cell.cell_id)

            target_id, _ = _launch_instance(
                ami_id=ami_id,
                instance_type=cell.instance_type,
                private_ip=aws_cfg.target_private_ip,
                name=f"nktest-target-{cell.cell_id}",
                aws_cfg=aws_cfg,
                run_id=opts.run_id,
            )
            instance_ids.append(target_id)

            ud_script = render_cloud_client_script(
                target_ip=aws_cfg.target_private_ip,
                target_port=sample.guest_port,
                sample=sample,
                suites=cell.suites,
                bench_conns=opts.bench_conns,
                bench_dur_s=opts.bench_dur_s,
                bench_threads=opts.bench_threads,
                serve_http=True,
            )
            ud_file = cell_dir / "client_userdata.sh"
            ud_file.write_text(ud_script, encoding="utf-8")

            client_id, client_pub = _launch_instance(
                ami_id=aws_cfg.client_ami,
                instance_type=aws_cfg.client_instance_type,
                private_ip=aws_cfg.client_private_ip,
                name=f"nktest-client-{cell.cell_id}",
                aws_cfg=aws_cfg,
                run_id=opts.run_id,
                user_data_file=ud_file,
            )
            instance_ids.append(client_id)

            deadline = time.monotonic() + opts.timeout_s
            diag_text = ""
            res_text = ""
            while time.monotonic() < deadline:
                if client_pub:
                    diag_text = _fetch_http(f"http://{client_pub}/diag.txt")
                    if "ALL_DONE" in diag_text:
                        res_text = _fetch_http(f"http://{client_pub}/result.json")
                        break
                time.sleep(5)

            if res_text:
                data = json.loads(res_text)
                outcome = WorkloadOutcome(
                    smoke_ok=bool(data.get("smoke_ok", False)),
                    req_s=float(data.get("req_s", 0.0)),
                    p50_ms=float(data.get("p50_ms", 0.0)),
                    p99_ms=float(data.get("p99_ms", 0.0)),
                    non2xx=int(data.get("non2xx", 0)),
                    socket_errors=int(data.get("socket_errors", 0)),
                    error=str(data.get("error", "")),
                    raw_log=diag_text,
                )
            else:
                outcome = WorkloadOutcome(
                    smoke_ok=False,
                    error="EC2 client run timed out before ALL_DONE",
                    raw_log=diag_text,
                )

            con_out = _aws(
                ["ec2", "get-console-output", "--instance-id", target_id, "--latest"],
                aws_cfg.region,
                check=False,
            )
            if con_out:
                serial_text = json.loads(con_out).get("Output", "")
        finally:
            if instance_ids:
                _aws(["ec2", "terminate-instances", "--instance-ids", *instance_ids], aws_cfg.region, check=False)
                _aws(["ec2", "wait", "instance-terminated", "--instance-ids", *instance_ids], aws_cfg.region, check=False)
            if ami_id:
                _aws(["ec2", "deregister-image", "--image-id", ami_id], aws_cfg.region, check=False)
            if snapshot_id:
                _aws(["ec2", "delete-snapshot", "--snapshot-id", snapshot_id], aws_cfg.region, check=False)

        return outcome, serial_text

    def gc(self, env_cfg: EnvConfig, max_age_minutes: int = 60, dry_run: bool = False) -> list[str]:
        region = env_cfg.aws.region
        cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=max_age_minutes)
        actions: list[str] = []

        desc = json.loads(
            _aws(
                [
                    "ec2",
                    "describe-instances",
                    "--filters",
                    "Name=tag:nktest-managed,Values=true",
                    "Name=instance-state-name,Values=pending,running,stopping,stopped",
                ],
                region,
            )
        )
        stale_ids: list[str] = []
        for res in desc.get("Reservations", []):
            for inst in res.get("Instances", []):
                lt = datetime.datetime.fromisoformat(inst["LaunchTime"].replace("Z", "+00:00"))
                if lt < cutoff:
                    stale_ids.append(inst["InstanceId"])
        if stale_ids:
            actions.append(f"ec2: terminate instances {stale_ids}")
            if not dry_run:
                _aws(["ec2", "terminate-instances", "--instance-ids", *stale_ids], region, check=False)

        imgs = json.loads(
            _aws(
                ["ec2", "describe-images", "--owners", "self", "--filters", "Name=tag:nktest-managed,Values=true"],
                region,
            )
        )
        for img in imgs.get("Images", []):
            ct = datetime.datetime.fromisoformat(img["CreationDate"].replace("Z", "+00:00"))
            if ct < cutoff:
                actions.append(f"ec2: deregister image {img['ImageId']}")
                if not dry_run:
                    _aws(["ec2", "deregister-image", "--image-id", img["ImageId"]], region, check=False)

        snaps = json.loads(
            _aws(
                ["ec2", "describe-snapshots", "--owner-ids", "self", "--filters", "Name=tag:nktest-managed,Values=true"],
                region,
            )
        )
        for snap in snaps.get("Snapshots", []):
            st = datetime.datetime.fromisoformat(snap["StartTime"].replace("Z", "+00:00"))
            if st < cutoff:
                actions.append(f"ec2: delete snapshot {snap['SnapshotId']}")
                if not dry_run:
                    _aws(["ec2", "delete-snapshot", "--snapshot-id", snap["SnapshotId"]], region, check=False)

        return actions
