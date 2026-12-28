"""Bootable GRUB MBR raw disk builder for EC2 ENA and GCP gVNIC."""

from __future__ import annotations

import math
import shutil
import struct
import subprocess
from pathlib import Path


def _run(cmd: list[str]) -> None:
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\n{res.stderr.strip()}")


def create_bootable_disk(
    kernel_path: Path,
    work_dir: Path,
    initrd_path: Path | None = None,
    kernel_args: str = "",
    title: str = "NetKraft Unikernel",
) -> Path:
    """Create an MBR GRUB2 ext4 disk image (`disk.raw`) booting a Unikraft multiboot kernel."""
    staging_dir = work_dir / "grub-staging"
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    boot_dir = staging_dir / "boot"
    grub_dir = boot_dir / "grub" / "i386-pc"
    grub_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(kernel_path, boot_dir / "unikraft.bin")
    total_bytes = kernel_path.stat().st_size
    module_line = ""
    if initrd_path is not None and initrd_path.is_file():
        shutil.copy2(initrd_path, boot_dir / "initrd.cpio")
        total_bytes += initrd_path.stat().st_size
        module_line = "    module /boot/initrd.cpio\n"

    grub_src = Path("/usr/lib/grub/i386-pc")
    if not grub_src.is_dir():
        raise FileNotFoundError(
            "Missing /usr/lib/grub/i386-pc. Install grub-pc-bin to build cloud disk images."
        )
    for pattern in ("*.mod", "*.lst"):
        for mod in grub_src.glob(pattern):
            shutil.copy2(mod, grub_dir / mod.name)

    args_str = kernel_args.strip()
    multiboot_cmd = f"multiboot /boot/unikraft.bin unikraft {args_str} --" if args_str else "multiboot /boot/unikraft.bin unikraft --"
    grub_cfg = (
        "set default=0\n"
        "set timeout=0\n\n"
        "serial --unit=0 --speed=115200\n"
        "terminal_input serial console\n"
        "terminal_output serial console\n\n"
        f'menuentry "{title}" {{\n'
        '    echo "GRUB_BOOTING_UNIKRAFT"\n'
        f"    {multiboot_cmd}\n"
        f"{module_line}"
        "    boot\n"
        "}\n"
    )
    (boot_dir / "grub" / "grub.cfg").write_text(grub_cfg, encoding="utf-8")

    # Size disk dynamically with room for ext4 metadata and GRUB modules.
    payload_mb = math.ceil(total_bytes / (1024 * 1024))
    disk_mb = max(80, payload_mb + 40)
    part_mb = disk_mb - 1

    part1_img = work_dir / "part1.img"
    if part1_img.exists():
        part1_img.unlink()
    _run(["mkfs.ext4", "-F", "-L", "rootfs", "-d", str(staging_dir), str(part1_img), f"{part_mb}M"])

    disk_raw = work_dir / "disk.raw"
    if disk_raw.exists():
        disk_raw.unlink()
    with open(disk_raw, "wb") as fh:
        fh.seek(disk_mb * 1024 * 1024 - 1)
        fh.write(b"\0")

    _run(["parted", "-s", str(disk_raw), "mklabel", "msdos"])
    _run(["parted", "-s", str(disk_raw), "mkpart", "primary", "ext4", "1MiB", "100%"])
    _run(["parted", "-s", str(disk_raw), "set", "1", "boot", "on"])

    with open(part1_img, "rb") as src, open(disk_raw, "r+b") as dst:
        dst.seek(1024 * 1024)
        while chunk := src.read(1024 * 1024):
            dst.write(chunk)

    core_img = work_dir / "core.img"
    _run(
        [
            "grub-mkimage",
            "-O",
            "i386-pc",
            "-o",
            str(core_img),
            "-p",
            "(hd0,msdos1)/boot/grub",
            "biosdisk",
            "part_msdos",
            "ext2",
            "multiboot",
            "normal",
            "configfile",
            "serial",
            "terminfo",
        ]
    )

    boot_bytes = bytearray((grub_src / "boot.img").read_bytes())
    core_bytes = core_img.read_bytes()
    boot_bytes[0x1F4:0x1F8] = struct.pack("<I", 1)
    with open(disk_raw, "r+b") as dst:
        dst.seek(0)
        dst.write(boot_bytes[:440])
        dst.seek(512)
        dst.write(core_bytes)

    return disk_raw


def create_gcp_tarball(disk_raw: Path, work_dir: Path) -> Path:
    """Pack disk.raw into a GCE-compatible sparse oldgnu tar.gz archive."""
    tar_path = work_dir / "disk.raw.tar.gz"
    if tar_path.exists():
        tar_path.unlink()
    _run(
        [
            "tar",
            "--format=oldgnu",
            "-Sczf",
            str(tar_path),
            "-C",
            str(disk_raw.parent),
            disk_raw.name,
        ]
    )
    return tar_path
