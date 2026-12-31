"""Configuration, sample manifest, and matrix loader for nktest."""

from __future__ import annotations

import os
import shlex
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[3]
NKTEST_DIR = Path(__file__).resolve().parents[1]
FRAGMENTS_DIR = NKTEST_DIR / "fragments"
DEFAULT_USER_CONFIG = Path.home() / ".config" / "nktest" / "env.toml"


@dataclass
class HostConfig:
    name: str
    ssh_target: str
    remote_dir: str = "/tmp/nktest-runs"
    tap_if: str = "tap0"
    tap_guest_ip: str = "10.0.2.15"
    tap_host_ip: str = "10.0.2.2"
    tap_mac: str = "52:54:00:12:34:56"
    host_tap_if: str = "nktap0"
    host_tap_ip: str = "10.88.0.2"
    xdp_mode: str = "veth"
    xdp_if: str = "nkxdp0"
    xdp_peer_if: str = "nkxdp1"
    xdp_client_netns: str = "nkxdp-cli"
    xdp_ip: str = "10.92.0.2"
    xdp_peer_ip: str = "10.92.0.1"
    xdp_spin_us: int = 50
    xdp_nic_if: str = "enp61s0"
    accel: str = "kvm"
    wrk_bin: str = "wrk"
    # Kernel image for the linux-qemu arm. /boot images are often
    # root-only on the guest host; copy one somewhere readable first.
    linux_kernel: str = "/boot/vmlinuz"
    # Where the load generator runs. "host": wrk runs on this host
    # against 127.0.0.1 (phase-1 behavior). "local": wrk runs on the
    # machine running nktest, across the network to this host. The
    # QEMU forward then binds bench_bind, and server CPU is sampled
    # over ssh. Single-queue (passt/user) nets only.
    bench_from: str = "host"
    # Address the QEMU/passt forward binds on this host when
    # bench_from = "local", e.g. the host LAN address.
    bench_bind: str = "127.0.0.1"
    # Address the local generator dials when bench_from = "local".
    # Defaults to bench_bind.
    bench_dial: str = ""
    extra_ssh_args: list[str] = field(default_factory=list)


@dataclass
class AwsConfig:
    region: str = "us-east-1"
    subnet_id: str = ""
    security_group_id: str = ""
    client_ami: str = ""
    client_instance_type: str = "c6a.large"
    target_private_ip: str = "172.31.16.153"
    client_private_ip: str = "172.31.16.161"
    ena_root: str = ""
    instance_types: dict[str, str] = field(
        default_factory=lambda: {
            "1": "c6a.large",
            "2": "c6a.large",
            "4": "c6a.xlarge",
            "8": "c6a.2xlarge",
        }
    )


@dataclass
class GcpConfig:
    project: str = ""
    zone: str = "us-east1-b"
    subnet: str = "default"
    gcs_bucket: str = ""
    target_private_ip: str = "10.150.0.10"
    client_private_ip: str = "10.150.0.11"
    gateway_ip: str = "10.150.0.1"
    netmask: str = "255.255.240.0"
    client_machine_type: str = "e2-standard-2"
    client_image_family: str = "ubuntu-2404-lts-amd64"
    client_image_project: str = "ubuntu-os-cloud"
    network_tags: list[str] = field(default_factory=list)
    gcp_root: str = ""
    gve_root: str = ""
    machine_types: dict[str, str] = field(
        default_factory=lambda: {
            "1": "n2-standard-2",
            "2": "n2-standard-2",
            "4": "c3-standard-4",
            "8": "c3-standard-8",
        }
    )


@dataclass
class EnvConfig:
    hosts: dict[str, HostConfig] = field(default_factory=dict)
    aws: AwsConfig = field(default_factory=AwsConfig)
    gcp: GcpConfig = field(default_factory=GcpConfig)
    local_tap_if: str = "tap0"
    local_tap_guest_ip: str = "10.0.2.15"
    local_tap_mac: str = "52:54:00:12:34:56"
    local_host_tap_if: str = "nktap0"
    local_host_tap_ip: str = "10.88.0.2"
    local_wrk_bin: str = "wrk"


@dataclass
class SampleSpec:
    name: str
    directory: Path
    kind: str  # "elfloader" | "native" | "baremetal"
    guest_port: int = 3000
    embed_initrd: bool = False
    app_args: str = ""
    net_mode: str = "passt"
    mem_mb: int = 2048
    health_path: str = "/"
    health_expect_status: int = 200
    health_expect_regex: str = ""
    bench_protos: list[str] = field(default_factory=lambda: ["ipv4"])
    supported_envs: list[str] = field(default_factory=lambda: ["qemu", "ec2", "gcp"])
    extra_env: dict[str, str] = field(default_factory=dict)
    variants: dict[str, dict[str, Any]] = field(default_factory=dict)
    functional_download_path: str = ""
    functional_download_min_bytes: int = 1048576
    functional_download_sha256: str = ""
    functional_upload_path: str = ""
    functional_upload_bytes: int = 1048576
    functional_upload_verify_sha256: bool = False
    functional_tcp_echo_port: int = 0
    functional_udp_echo_port: int = 0


def parse_shell_env(path: Path) -> dict[str, str]:
    """Parse simple KEY=VALUE assignments from a POSIX sample.env file."""
    if not path.is_file():
        return {}
    result: dict[str, str] = {}
    lines = path.read_text(encoding="utf-8").splitlines()
    idx = 0
    while idx < len(lines):
        raw = lines[idx].strip()
        idx += 1
        if not raw or raw.startswith("#") or "=" not in raw:
            continue
        key, val = raw.split("=", 1)
        key = key.strip()
        # Handle multiline double-quoted values (e.g. LINUX_ENV).
        while val.count('"') % 2 == 1 and idx < len(lines):
            val += "\n" + lines[idx]
            idx += 1
        try:
            tokens = shlex.split(val)
            parsed = tokens[0] if len(tokens) == 1 else " ".join(tokens)
        except ValueError:
            parsed = val.strip().strip('"').strip("'")
        result[key] = parsed
    return result


def detect_sample_kind(sample_dir: Path, env_map: dict[str, str]) -> str:
    if "SAMPLE_KIND" in env_map:
        return env_map["SAMPLE_KIND"]
    if sample_dir.name == "host":
        return "host"
    makefile = sample_dir / "Makefile"
    if makefile.is_file():
        text = makefile.read_text(encoding="utf-8", errors="replace")
        if "elfloader.mk" in text:
            return "elfloader"
        if "unikraft.mk" in text:
            return "native"
    if (sample_dir / "defconfig.app").is_file():
        return "elfloader"
    return "baremetal"


def load_variants(sample_dir: Path) -> dict[str, dict[str, Any]]:
    """Load build variants from samples/<name>/variants.toml.

    Each entry maps a variant name to one defconfig file and extra make
    variables. Example:

        [variant.fork-lwip]
        defconfig = "defconfig-lwip"
        make_args = ["STACK=lwip"]
    """
    path = sample_dir / "variants.toml"
    if not path.is_file():
        return {}
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    table = raw.get("variant", {})
    variants: dict[str, dict[str, Any]] = {}
    for name, tbl in table.items():
        if not isinstance(tbl, dict):
            raise ValueError(f"variant '{name}' in {path} must be a table")
        make_args = tbl.get("make_args", [])
        if not isinstance(make_args, list) or any(
            not isinstance(arg, str) for arg in make_args
        ):
            raise ValueError(f"variant '{name}' make_args must be a list of strings")
        variants[name] = {
            "defconfig": str(tbl.get("defconfig", "defconfig")),
            "make_args": [str(arg) for arg in make_args],
            # "unikernel" (default) or "host": a host build compiles the
            # app with the C compiler through `make host`, no Unikraft.
            "build": str(tbl.get("build", "unikernel")),
        }
    return variants


def load_sample(name: str, repo_root: Path = REPO_ROOT) -> SampleSpec:
    sample_dir = repo_root / "samples" / name
    if not sample_dir.is_dir():
        raise FileNotFoundError(f"Sample directory not found: {sample_dir}")
    env_map = parse_shell_env(sample_dir / "sample.env")
    kind = detect_sample_kind(sample_dir, env_map)

    default_port = (
        80 if name in {"nginx", "host"} else (8080 if kind == "baremetal" else 3000)
    )
    guest_port = int(env_map.get("GUEST_PORT", str(default_port)))
    embed_default = "1" if kind in {"native", "host"} else "0"
    embed_initrd = env_map.get("EMBED_INITRD", embed_default) == "1"
    protos = env_map.get("BENCH_PROTOS", "ipv4").split()
    default_envs = "host" if kind == "host" else "qemu ec2 gcp"
    envs = env_map.get("SUPPORTED_ENVS", default_envs).split()
    echo_default = "7" if kind == "host" else "0"

    return SampleSpec(
        name=env_map.get("SAMPLE_NAME", name),
        directory=sample_dir,
        kind=kind,
        guest_port=guest_port,
        embed_initrd=embed_initrd,
        app_args=env_map.get("APP_ARGS", ""),
        net_mode=env_map.get("NET", "passt"),
        mem_mb=int(env_map.get("MEM", "2048")),
        health_path=env_map.get("HEALTH_PATH", "/"),
        health_expect_status=int(env_map.get("HEALTH_EXPECT_STATUS", "200")),
        health_expect_regex=env_map.get("HEALTH_EXPECT_REGEX", ""),
        bench_protos=protos,
        supported_envs=envs,
        extra_env=env_map,
        variants=load_variants(sample_dir),
        functional_download_path=env_map.get("FUNCTIONAL_DOWNLOAD_PATH", ""),
        functional_download_min_bytes=int(
            env_map.get("FUNCTIONAL_DOWNLOAD_MIN_BYTES", "1048576")
        ),
        functional_download_sha256=env_map.get("FUNCTIONAL_DOWNLOAD_SHA256", ""),
        functional_upload_path=env_map.get("FUNCTIONAL_UPLOAD_PATH", ""),
        functional_upload_bytes=int(env_map.get("FUNCTIONAL_UPLOAD_BYTES", "1048576")),
        functional_upload_verify_sha256=(
            env_map.get("FUNCTIONAL_UPLOAD_VERIFY_SHA256", "0") == "1"
        ),
        functional_tcp_echo_port=int(
            env_map.get("FUNCTIONAL_TCP_ECHO_PORT", echo_default)
        ),
        functional_udp_echo_port=int(
            env_map.get("FUNCTIONAL_UDP_ECHO_PORT", echo_default)
        ),
    )


def discover_samples(repo_root: Path = REPO_ROOT) -> list[SampleSpec]:
    samples_root = repo_root / "samples"
    found: list[SampleSpec] = []
    if not samples_root.is_dir():
        return found
    for entry in sorted(samples_root.iterdir()):
        if not entry.is_dir():
            continue
        if entry.name.startswith(".") or entry.name == "common":
            continue
        if entry.name != "host" and not (entry / "Makefile").is_file():
            continue
        found.append(load_sample(entry.name, repo_root=repo_root))
    return found


def load_env_config(config_path: Path | None = None) -> EnvConfig:
    """Load ~/.config/nktest/env.toml (or NKTEST_CONFIG) with env var overrides."""
    path = config_path
    if path is None:
        env_override = os.environ.get("NKTEST_CONFIG")
        path = Path(env_override) if env_override else DEFAULT_USER_CONFIG

    raw: dict[str, Any] = {}
    if path.is_file():
        raw = tomllib.loads(path.read_text(encoding="utf-8"))

    cfg = EnvConfig()
    local_tbl = raw.get("local", {})
    cfg.local_tap_if = os.environ.get(
        "NKTEST_LOCAL_TAP_IF", local_tbl.get("tap_if", cfg.local_tap_if)
    )
    cfg.local_tap_guest_ip = os.environ.get(
        "NKTEST_LOCAL_TAP_GUEST_IP",
        local_tbl.get("tap_guest_ip", cfg.local_tap_guest_ip),
    )
    cfg.local_tap_mac = os.environ.get(
        "NKTEST_LOCAL_TAP_MAC", local_tbl.get("tap_mac", cfg.local_tap_mac)
    )
    cfg.local_host_tap_if = os.environ.get(
        "NKTEST_LOCAL_HOST_TAP_IF", local_tbl.get("host_tap_if", cfg.local_host_tap_if)
    )
    cfg.local_host_tap_ip = os.environ.get(
        "NKTEST_LOCAL_HOST_TAP_IP", local_tbl.get("host_tap_ip", cfg.local_host_tap_ip)
    )
    cfg.local_wrk_bin = os.environ.get(
        "WRK", local_tbl.get("wrk_bin", cfg.local_wrk_bin)
    )

    for host_name, htbl in raw.get("hosts", {}).items():
        cfg.hosts[host_name] = HostConfig(
            name=host_name,
            ssh_target=htbl.get("ssh_target", host_name),
            remote_dir=htbl.get("remote_dir", "/tmp/nktest-runs"),
            tap_if=htbl.get("tap_if", "tap0"),
            tap_guest_ip=htbl.get("tap_guest_ip", "10.0.2.15"),
            tap_host_ip=htbl.get("tap_host_ip", "10.0.2.2"),
            tap_mac=htbl.get("tap_mac", "52:54:00:12:34:56"),
            host_tap_if=htbl.get("host_tap_if", "nktap0"),
            host_tap_ip=htbl.get("host_tap_ip", "10.88.0.2"),
            xdp_mode=htbl.get("xdp_mode", "veth"),
            xdp_if=htbl.get("xdp_if", "nkxdp0"),
            xdp_peer_if=htbl.get("xdp_peer_if", "nkxdp1"),
            xdp_client_netns=htbl.get("xdp_client_netns", "nkxdp-cli"),
            xdp_ip=htbl.get("xdp_ip", "10.92.0.2"),
            xdp_peer_ip=htbl.get("xdp_peer_ip", "10.92.0.1"),
            xdp_spin_us=int(htbl.get("xdp_spin_us", 50)),
            xdp_nic_if=htbl.get("xdp_nic_if", "enp61s0"),
            accel=htbl.get("accel", "kvm"),
            wrk_bin=htbl.get("wrk_bin", "wrk"),
            linux_kernel=htbl.get("linux_kernel", "/boot/vmlinuz"),
            bench_from=htbl.get("bench_from", "host"),
            bench_bind=htbl.get("bench_bind", "127.0.0.1"),
            bench_dial=htbl.get("bench_dial", ""),
            extra_ssh_args=list(htbl.get("extra_ssh_args", [])),
        )

    aws_tbl = raw.get("aws", {})
    cfg.aws = AwsConfig(
        region=os.environ.get("AWS_REGION", aws_tbl.get("region", cfg.aws.region)),
        subnet_id=os.environ.get("SUBNET_ID", aws_tbl.get("subnet_id", "")),
        security_group_id=os.environ.get("SG_ID", aws_tbl.get("security_group_id", "")),
        client_ami=os.environ.get("UBUNTU_AMI", aws_tbl.get("client_ami", "")),
        client_instance_type=os.environ.get(
            "NKTEST_AWS_CLIENT_TYPE", aws_tbl.get("client_instance_type", "c6a.large")
        ),
        target_private_ip=os.environ.get(
            "TARGET_PRIVATE_IP", aws_tbl.get("target_private_ip", "172.31.16.153")
        ),
        client_private_ip=os.environ.get(
            "CLIENT_PRIVATE_IP", aws_tbl.get("client_private_ip", "172.31.16.161")
        ),
        ena_root=os.environ.get("ENA_ROOT", aws_tbl.get("ena_root", "")),
        instance_types={
            **cfg.aws.instance_types,
            **{str(k): str(v) for k, v in aws_tbl.get("instance_types", {}).items()},
        },
    )

    gcp_tbl = raw.get("gcp", {})
    cfg.gcp = GcpConfig(
        project=os.environ.get("NKTEST_GCP_PROJECT", gcp_tbl.get("project", "")),
        zone=os.environ.get("NKTEST_GCP_ZONE", gcp_tbl.get("zone", "us-east1-b")),
        subnet=os.environ.get("NKTEST_GCP_SUBNET", gcp_tbl.get("subnet", "default")),
        gcs_bucket=os.environ.get("NKTEST_GCP_BUCKET", gcp_tbl.get("gcs_bucket", "")),
        target_private_ip=os.environ.get(
            "NKTEST_GCP_TARGET_IP", gcp_tbl.get("target_private_ip", "10.150.0.10")
        ),
        client_private_ip=os.environ.get(
            "NKTEST_GCP_CLIENT_IP", gcp_tbl.get("client_private_ip", "10.150.0.11")
        ),
        gateway_ip=os.environ.get(
            "NKTEST_GCP_GATEWAY_IP", gcp_tbl.get("gateway_ip", "10.150.0.1")
        ),
        netmask=os.environ.get(
            "NKTEST_GCP_NETMASK", gcp_tbl.get("netmask", "255.255.240.0")
        ),
        client_machine_type=os.environ.get(
            "NKTEST_GCP_CLIENT_TYPE",
            gcp_tbl.get("client_machine_type", "e2-standard-2"),
        ),
        client_image_family=gcp_tbl.get("client_image_family", "ubuntu-2404-lts-amd64"),
        client_image_project=gcp_tbl.get("client_image_project", "ubuntu-os-cloud"),
        network_tags=list(gcp_tbl.get("network_tags", [])),
        gcp_root=os.environ.get("GCP_ROOT", gcp_tbl.get("gcp_root", "")),
        gve_root=os.environ.get("GVE_ROOT", gcp_tbl.get("gve_root", "")),
        machine_types={
            **cfg.gcp.machine_types,
            **{str(k): str(v) for k, v in gcp_tbl.get("machine_types", {}).items()},
        },
    )
    return cfg


def load_matrix_file(path: Path) -> dict[str, Any]:
    """Load a TOML matrix preset file."""
    return tomllib.loads(path.read_text(encoding="utf-8"))
