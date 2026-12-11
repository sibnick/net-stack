#!/usr/bin/env python3
"""
End-to-end AWS EC2 validation for NetKraft multi-queue ENA and SocketShardT.

Builds a 64 MiB GRUB disk image from build/ena-sharded/ena-sharded_qemu-x86_64,
uploads it via EBS Direct API, boots a 2-vCPU c6a.large target and a t3.micro
Ubuntu client, runs Phase A (120 distinct TCP connections) and Phase B
(24 concurrent persistent connections x 10 keep-alive requests), captures target
serial console output, tears down all AWS resources, and verifies all gates.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
INSTANCE_TYPE = os.environ.get("INSTANCE_TYPE", "c6a.large")
CLIENT_INSTANCE_TYPE = os.environ.get("SMOKE_CLIENT_TYPE", "t3.micro")
SUBNET_ID = os.environ.get("SUBNET_ID", "subnet-0e6ba9e8b1e7dcdf0")
SG_ID = os.environ.get("SG_ID", "sg-0ac75f6a09207fcfe")
UBUNTU_AMI = os.environ.get("UBUNTU_AMI", "ami-0045d7fc2ad003464")
TARGET_PRIVATE_IP = os.environ.get("TARGET_PRIVATE_IP", "172.31.16.153")
CLIENT_PRIVATE_IP = os.environ.get("CLIENT_PRIVATE_IP", "172.31.16.161")
BLOCK_SIZE = 524288  # 512 KiB EBS Direct block size.

CLIENT_VALIDATE_PY = r"""#!/usr/bin/env python3
import concurrent.futures
import http.client
import json
import re
import subprocess
import sys
import time

TARGET = sys.argv[1]
PORT = int(sys.argv[2])
BODY_RE = re.compile(r"^shard=(\d+) cpu=(\d+) qid=(\d+) req=(\d+) total=(\d+)\n?$")
# tcpdump spells bad checksums as "cksum 0x... (incorrect -> 0x...)"
# for TCP/UDP and "bad cksum" for the IPv4 header (ticket f68a61f8b4).
# Capturing needs client-NIC checksum validation off, set below, so the
# raw wire checksums reach tcpdump.
BAD_CSUM_RE = re.compile(r"\(incorrect ->|\bbad cksum", re.IGNORECASE)

def parse_body(raw):
    m = BODY_RE.match(raw)
    if not m:
        raise ValueError(f"unexpected body: {raw!r}")
    return {
        "shard": int(m.group(1)),
        "cpu": int(m.group(2)),
        "qid": int(m.group(3)),
        "req": int(m.group(4)),
        "total": int(m.group(5)),
    }

def run_phase_a(n_conns=120):
    results = []
    errors = []
    for i in range(n_conns):
        conn = None
        try:
            conn = http.client.HTTPConnection(TARGET, PORT, timeout=10)
            conn.request("GET", f"/a/{i}", headers={"Connection": "close"})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            if resp.status != 200:
                errors.append(f"phase_a[{i}] status={resp.status}")
                continue
            parsed = parse_body(body)
            results.append(parsed)
        except Exception as exc:
            errors.append(f"phase_a[{i}] exc={exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    return results, errors

def run_phase_b_worker(worker_id, reqs_per_conn=10):
    conn = None
    seen = []
    errors = []
    try:
        conn = http.client.HTTPConnection(TARGET, PORT, timeout=10)
        for r in range(reqs_per_conn):
            headers = {"Connection": "keep-alive" if r + 1 < reqs_per_conn else "close"}
            conn.request("GET", f"/b/{worker_id}/{r}", headers=headers)
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            if resp.status != 200:
                errors.append(f"phase_b[{worker_id}:{r}] status={resp.status}")
                continue
            parsed = parse_body(body)
            seen.append(parsed)
    except Exception as exc:
        errors.append(f"phase_b[{worker_id}] exc={exc}")
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return seen, errors

<<<<<<< BEGIN MERGE CONFLICT: local copy shown first <<<<<<<<<<<< (line 112)
def start_wire_capture():
    # Turn off client-NIC checksum validation so tcpdump sees the
    # raw wire checksums, then sample frames during phases A, B, and
    # C. Returns (proc, fh, dev); proc is None when tcpdump is
    # missing. [Ticket f68a61f8b4]
    dev = "eth0"
    try:
        out = subprocess.run(["ip", "route", "get", TARGET], capture_output=True,
                text=True, timeout=5).stdout
        m = re.search(r"dev (\S+)", out)
        if m:
            dev = m.group(1)
    except Exception:
        pass
    for feat in ("rx-check", "tx-check"):
        try:
            subprocess.run(["ethtool", "-K", dev, feat, "off"], capture_output=True,
                    timeout=5)
        except Exception:
            pass
    try:
        fh = open("/tmp/wire.txt", "w", encoding="utf-8", errors="replace")
        proc = subprocess.Popen(["tcpdump", "-i", dev, "-nn", "-vv", "-c", "8000",
                "tcp or udp"], stdout=fh, stderr=subprocess.DEVNULL)
        return proc, fh, dev
    except Exception:
        return None, None, dev

def finish_wire_capture(proc, fh, dev):
    out = {"wire_check": "tcpdump-missing", "wire_pkts": 0, "wire_bad_csum": 0}
    if proc is not None:
        time.sleep(0.3)
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        if fh is not None:
            fh.close()
        out["wire_check"] = "ran"
        try:
            with open("/tmp/wire.txt", "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
            out["wire_pkts"] = sum(1 for ln in lines
                    if re.search(r"(^|\s)IP[6]? ", ln))
            bad = [ln for ln in lines if BAD_CSUM_RE.search(ln)]
            out["wire_bad_csum"] = len(bad)
            out["wire_bad_sample"] = [ln[:220] for ln in bad[:25]]
        except Exception:
            out["wire_check"] = "capture-file-missing"
    for feat in ("rx-check", "tx-check"):
        try:
            subprocess.run(["ethtool", "-K", dev, feat, "on"], capture_output=True,
                    timeout=5)
        except Exception:
            pass
    return out

def run_phase_c(n_conns=24):
    # Multi-KB path: the target pads the body past one MSS, so each
    # response arrives as several segments. Checks status and that the
    # full padded body is readable. [Ticket f68a61f8b4]
    ok = 0
    errors = []
    for i in range(n_conns):
        conn = None
        try:
            conn = http.client.HTTPConnection(TARGET, PORT, timeout=10)
            conn.request("GET", f"/big/{i}", headers={"Connection": "close"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status == 200 and len(body) >= 1500:
                ok += 1
            else:
                errors.append(f"phase_c[{i}] status={resp.status} len={len(body)}")
        except Exception as exc:
            errors.append(f"phase_c[{i}] exc={exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    return ok, errors

||||||| COMMON ANCESTOR content follows ||||||||||||||||||||||||| (line 118)
def start_wire_capture():
    # Turn off client-NIC checksum validation so tcpdump sees the
    # raw wire checksums, then sample frames during phases A, B, and
    # C. Returns (proc, fh, dev); proc is None when tcpdump is
    # missing. [Ticket f68a61f8b4]
    dev = "eth0"
    try:
        out = subprocess.run(["ip", "route", "get", TARGET], capture_output=True,
                text=True, timeout=5).stdout
        m = re.search(r"dev (\S+)", out)
        if m:
            dev = m.group(1)
    except Exception:
        pass
    for feat in ("rx-check", "tx-check"):
        try:
            subprocess.run(["ethtool", "-K", dev, feat, "off"], capture_output=True,
                    timeout=5)
        except Exception:
            pass
    try:
        fh = open("/tmp/wire.txt", "w", encoding="utf-8", errors="replace")
        proc = subprocess.Popen(["tcpdump", "-i", dev, "-nn", "-vv", "-c", "8000",
                "tcp or udp"], stdout=fh, stderr=subprocess.DEVNULL)
        return proc, fh, dev
    except Exception:
        return None, None, dev

def finish_wire_capture(proc, fh, dev):
    out = {"wire_check": "tcpdump-missing", "wire_pkts": 0, "wire_bad_csum": 0}
    if proc is not None:
        time.sleep(0.3)
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        if fh is not None:
            fh.close()
        out["wire_check"] = "ran"
        try:
            with open("/tmp/wire.txt", "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
            out["wire_pkts"] = sum(1 for ln in text.splitlines()
                    if ln.startswith("IP ") or ln.startswith("IP6 "))
            out["wire_bad_csum"] = len(BAD_CSUM_RE.findall(text))
        except Exception:
            out["wire_check"] = "capture-file-missing"
    for feat in ("rx-check", "tx-check"):
        try:
            subprocess.run(["ethtool", "-K", dev, feat, "on"], capture_output=True,
                    timeout=5)
        except Exception:
            pass
    return out

def run_phase_c(n_conns=24):
    # Multi-KB path: the target pads the body past one MSS, so each
    # response arrives as several segments. Checks status and that the
    # full padded body is readable. [Ticket f68a61f8b4]
    ok = 0
    errors = []
    for i in range(n_conns):
        conn = None
        try:
            conn = http.client.HTTPConnection(TARGET, PORT, timeout=10)
            conn.request("GET", f"/big/{i}", headers={"Connection": "close"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status == 200 and len(body) >= 1500:
                ok += 1
            else:
                errors.append(f"phase_c[{i}] status={resp.status} len={len(body)}")
        except Exception as exc:
            errors.append(f"phase_c[{i}] exc={exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    return ok, errors

def main():
####### SUGGESTED CONFLICT RESOLUTION follows ###################
def start_wire_capture():
    # Turn off client-NIC checksum validation so tcpdump sees the
    # raw wire checksums, then sample frames during phases A, B, and
    # C. Returns (proc, fh, dev); proc is None when tcpdump is
    # missing. [Ticket f68a61f8b4]
    dev = "eth0"
    try:
        out = subprocess.run(["ip", "route", "get", TARGET], capture_output=True,
                text=True, timeout=5).stdout
        m = re.search(r"dev (\S+)", out)
        if m:
            dev = m.group(1)
    except Exception:
        pass
    for feat in ("rx-check", "tx-check"):
        try:
            subprocess.run(["ethtool", "-K", dev, feat, "off"], capture_output=True,
                    timeout=5)
        except Exception:
            pass
    try:
        fh = open("/tmp/wire.txt", "w", encoding="utf-8", errors="replace")
        proc = subprocess.Popen(["tcpdump", "-i", dev, "-nn", "-vv", "-c", "8000",
                "tcp or udp"], stdout=fh, stderr=subprocess.DEVNULL)
        return proc, fh, dev
    except Exception:
        return None, None, dev

def finish_wire_capture(proc, fh, dev):
    out = {"wire_check": "tcpdump-missing", "wire_pkts": 0, "wire_bad_csum": 0}
    if proc is not None:
        time.sleep(0.3)
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        if fh is not None:
            fh.close()
        out["wire_check"] = "ran"
        try:
            with open("/tmp/wire.txt", "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
            out["wire_pkts"] = sum(1 for ln in text.splitlines()
                    if ln.startswith("IP ") or ln.startswith("IP6 "))
            out["wire_bad_csum"] = len(BAD_CSUM_RE.findall(text))
        except Exception:
            out["wire_check"] = "capture-file-missing"
    for feat in ("rx-check", "tx-check"):
        try:
            subprocess.run(["ethtool", "-K", dev, feat, "on"], capture_output=True,
                    timeout=5)
        except Exception:
            pass
    return out

def run_phase_c(n_conns=24):
    # Multi-KB path: the target pads the body past one MSS, so each
    # response arrives as several segments. Checks status and that the
    # full padded body is readable. [Ticket f68a61f8b4]
    ok = 0
    errors = []
    for i in range(n_conns):
        conn = None
        try:
            conn = http.client.HTTPConnection(TARGET, PORT, timeout=10)
            conn.request("GET", f"/big/{i}", headers={"Connection": "close"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status == 200 and len(body) >= 1500:
                ok += 1
            else:
                errors.append(f"phase_c[{i}] status={resp.status} len={len(body)}")
        except Exception as exc:
            errors.append(f"phase_c[{i}] exc={exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    return ok, errors

def main():
||||||| COMMON ANCESTOR content follows ||||||||||||||||||||||||| (line 112)
def main():
======= MERGED IN content follows =============================== (line 118)
def start_wire_capture():
    # Turn off client-NIC checksum validation so tcpdump sees the
    # raw wire checksums, then sample frames during phases A, B, and
    # C. Returns (proc, fh, dev); proc is None when tcpdump is
    # missing. [Ticket f68a61f8b4]
    dev = "eth0"
    try:
        out = subprocess.run(["ip", "route", "get", TARGET], capture_output=True,
                text=True, timeout=5).stdout
        m = re.search(r"dev (\S+)", out)
        if m:
            dev = m.group(1)
    except Exception:
        pass
    for feat in ("rx-check", "tx-check"):
        try:
            subprocess.run(["ethtool", "-K", dev, feat, "off"], capture_output=True,
                    timeout=5)
        except Exception:
            pass
    try:
        fh = open("/tmp/wire.txt", "w", encoding="utf-8", errors="replace")
        proc = subprocess.Popen(["tcpdump", "-i", dev, "-nn", "-vv", "-c", "8000",
                "tcp or udp"], stdout=fh, stderr=subprocess.DEVNULL)
        return proc, fh, dev
    except Exception:
        return None, None, dev

def finish_wire_capture(proc, fh, dev):
    out = {"wire_check": "tcpdump-missing", "wire_pkts": 0, "wire_bad_csum": 0}
    if proc is not None:
        time.sleep(0.3)
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        if fh is not None:
            fh.close()
        out["wire_check"] = "ran"
        try:
            with open("/tmp/wire.txt", "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
            out["wire_pkts"] = sum(1 for ln in text.splitlines()
                    if ln.startswith("IP ") or ln.startswith("IP6 "))
            out["wire_bad_csum"] = len(BAD_CSUM_RE.findall(text))
        except Exception:
            out["wire_check"] = "capture-file-missing"
    for feat in ("rx-check", "tx-check"):
        try:
            subprocess.run(["ethtool", "-K", dev, feat, "on"], capture_output=True,
                    timeout=5)
        except Exception:
            pass
    return out

def run_phase_c(n_conns=24):
    # Multi-KB path: the target pads the body past one MSS, so each
    # response arrives as several segments. Checks status and that the
    # full padded body is readable. [Ticket f68a61f8b4]
    ok = 0
    errors = []
    for i in range(n_conns):
        conn = None
        try:
            conn = http.client.HTTPConnection(TARGET, PORT, timeout=10)
            conn.request("GET", f"/big/{i}", headers={"Connection": "close"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status == 200 and len(body) >= 1500:
                ok += 1
            else:
                errors.append(f"phase_c[{i}] status={resp.status} len={len(body)}")
        except Exception as exc:
            errors.append(f"phase_c[{i}] exc={exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    return ok, errors

def main():
>>>>>>> END MERGE CONFLICT >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
    t0 = time.time()
    cap_proc, cap_fh, cap_dev = start_wire_capture()
    pa_results, pa_errors = run_phase_a(120)

    pb_results = []
    pb_errors = []
    affinity_violations = 0
    pb_conns = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        futs = [pool.submit(run_phase_b_worker, w, 10) for w in range(24)]
        for fut in concurrent.futures.as_completed(futs):
            seen, errs = fut.result()
            pb_errors.extend(errs)
            pb_results.extend(seen)
            if seen:
                tuples = {(x["shard"], x["cpu"], x["qid"]) for x in seen}
                if len(tuples) != 1:
                    affinity_violations += 1
                pb_conns.append(seen[0])

    pc_ok, pc_errors = run_phase_c(24)
    wire = finish_wire_capture(cap_proc, cap_fh, cap_dev)

    all_conns = pa_results + pb_conns
    shard_conn_counts = {}
    cpu_conn_counts = {}
    for item in all_conns:
        s = str(item["shard"])
        c = str(item["cpu"])
        shard_conn_counts[s] = shard_conn_counts.get(s, 0) + 1
        cpu_conn_counts[c] = cpu_conn_counts.get(c, 0) + 1

    all_errors = pa_errors + pb_errors + pc_errors
    summary = {
        "target": f"{TARGET}:{PORT}",
        "elapsed_s": round(time.time() - t0, 3),
        "phase_a_ok": len(pa_results),
        "phase_a_expected": 120,
        "phase_b_ok": len(pb_results),
        "phase_b_expected": 240,
        "phase_b_conns": len(pb_conns),
<<<<<<< BEGIN MERGE CONFLICT: local copy shown first <<<<<<<<<<<< (line 319)
        "wire_bad_sample": wire.get("wire_bad_sample", []),
        "errors_count": len(all_errors),
####### SUGGESTED CONFLICT RESOLUTION follows ###################
        "phase_c_ok": pc_ok,
        "phase_c_expected": 24,
        "wire_check": wire["wire_check"],
        "wire_pkts": wire["wire_pkts"],
        "wire_bad_csum": wire["wire_bad_csum"],
        "errors_count": len(all_errors),
||||||| COMMON ANCESTOR content follows ||||||||||||||||||||||||| (line 150)
        "errors_count": len(all_errors),
======= MERGED IN content follows =============================== (line 243)
        "phase_c_ok": pc_ok,
        "phase_c_expected": 24,
        "wire_check": wire["wire_check"],
        "wire_pkts": wire["wire_pkts"],
        "wire_bad_csum": wire["wire_bad_csum"],
        "errors_count": len(all_errors),
>>>>>>> END MERGE CONFLICT >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
        "errors": all_errors[:20],
        "affinity_violations": affinity_violations,
        "shard_conn_counts": shard_conn_counts,
        "cpu_conn_counts": cpu_conn_counts,
        "shards_seen": sorted(int(k) for k in shard_conn_counts),
        "cpus_seen": sorted(int(k) for k in cpu_conn_counts),
    }
    print(json.dumps(summary, indent=2))
    with open("/root/result.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

if __name__ == "__main__":
    main()
"""


def run_cmd(cmd, check=True, capture=True):
    cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd
    print(f"[CMD] {cmd_str}")
    res = subprocess.run(
        cmd,
        shell=isinstance(cmd, str),
        check=check,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True,
    )
    if capture and res.returncode != 0:
        print(f"[STDERR] {res.stderr.strip()}")
    return res.stdout.strip() if capture and res.stdout else ""


def create_bootable_disk(kernel_path: Path, build_dir: Path) -> Path:
    print("==================================================")
    print("Step 1: Creating bootable GRUB disk image...")
    print("==================================================")
    staging_dir = build_dir / "staging"
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    boot_dir = staging_dir / "boot"
    grub_dir = boot_dir / "grub" / "i386-pc"
    grub_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy(kernel_path, boot_dir / "unikraft.bin")
    for f in Path("/usr/lib/grub/i386-pc").glob("*.mod"):
        shutil.copy(f, grub_dir)
    for f in Path("/usr/lib/grub/i386-pc").glob("*.lst"):
        shutil.copy(f, grub_dir)

    grub_cfg = """set default=0
set timeout=0

serial --unit=0 --speed=115200
terminal_input serial console
terminal_output serial console

menuentry "NetKraft ENA Sharded Validation" {
    echo "GRUB_BOOTING_UNIKRAFT"
    multiboot /boot/unikraft.bin unikraft --
    boot
}
"""
    (boot_dir / "grub" / "grub.cfg").write_text(grub_cfg, encoding="utf-8")

    part1_img = build_dir / "part1.img"
    if part1_img.exists():
        part1_img.unlink()
    run_cmd(f"mkfs.ext4 -F -L rootfs -d {staging_dir} {part1_img} 79M")

    disk_raw = build_dir / "disk.raw"
    if disk_raw.exists():
        disk_raw.unlink()
    with open(disk_raw, "wb") as f:
        f.seek(80 * 1024 * 1024 - 1)
        f.write(b"\0")

    run_cmd(f"parted -s {disk_raw} mklabel msdos")
    run_cmd(f"parted -s {disk_raw} mkpart primary ext4 1MiB 100%")
    run_cmd(f"parted -s {disk_raw} set 1 boot on")

    with open(part1_img, "rb") as src, open(disk_raw, "r+b") as dst:
        dst.seek(1024 * 1024)
        while chunk := src.read(1024 * 1024):
            dst.write(chunk)

    core_img = build_dir / "core.img"
    run_cmd(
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

    with open("/usr/lib/grub/i386-pc/boot.img", "rb") as f:
        boot = bytearray(f.read())
    with open(core_img, "rb") as f:
        core = f.read()

    boot[0x1F4:0x1F8] = struct.pack("<I", 1)
    with open(disk_raw, "r+b") as dst:
        dst.seek(0)
        dst.write(boot[:440])
        dst.seek(512)
        dst.write(core)

    print(
        f"[SUCCESS] Bootable disk ready: {disk_raw} ({disk_raw.stat().st_size} bytes)"
    )
    return disk_raw


def upload_ebs_snapshot(disk_raw: Path, build_dir: Path) -> str:
    print("==================================================")
    print("Step 2: Uploading disk image to EBS snapshot...")
    print("==================================================")
    desc = f"netkraft-ena-sharded-{int(time.time())}"
    start_out = run_cmd(
        [
            "aws",
            "ebs",
            "start-snapshot",
            "--volume-size",
            "1",
            "--description",
            desc,
            "--region",
            AWS_REGION,
            "--output",
            "json",
        ]
    )
    snapshot_id = json.loads(start_out)["SnapshotId"]
    print(f"[INFO] Started EBS snapshot: {snapshot_id}")

    disk_size = disk_raw.stat().st_size
    num_blocks = (disk_size + BLOCK_SIZE - 1) // BLOCK_SIZE
    changed_blocks = 0

    with open(disk_raw, "rb") as f:
        for block_idx in range(num_blocks):
            f.seek(block_idx * BLOCK_SIZE)
            data = f.read(BLOCK_SIZE)
            if not data:
                break
            if len(data) < BLOCK_SIZE:
                data = data.ljust(BLOCK_SIZE, b"\0")
            if not any(data):
                continue

            csum_b64 = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
            block_file = build_dir / f"block_{block_idx}.bin"
            block_file.write_bytes(data)
            try:
                run_cmd(
                    [
                        "aws",
                        "ebs",
                        "put-snapshot-block",
                        "--snapshot-id",
                        snapshot_id,
                        "--block-index",
                        str(block_idx),
                        "--block-data",
                        str(block_file),
                        "--data-length",
                        str(BLOCK_SIZE),
                        "--checksum",
                        csum_b64,
                        "--checksum-algorithm",
                        "SHA256",
                        "--region",
                        AWS_REGION,
                        "--output",
                        "json",
                    ]
                )
            finally:
                if block_file.exists():
                    block_file.unlink()
            changed_blocks += 1

    print(
        f"[INFO] Completing snapshot {snapshot_id} ({changed_blocks} non-zero blocks)..."
    )
    run_cmd(
        [
            "aws",
            "ebs",
            "complete-snapshot",
            "--snapshot-id",
            snapshot_id,
            "--changed-blocks-count",
            str(changed_blocks),
            "--region",
            AWS_REGION,
            "--output",
            "json",
        ]
    )

    while True:
        state = run_cmd(
            [
                "aws",
                "ec2",
                "describe-snapshots",
                "--snapshot-ids",
                snapshot_id,
                "--region",
                AWS_REGION,
                "--query",
                "Snapshots[0].State",
                "--output",
                "text",
            ]
        )
        if state == "completed":
            print(f"[SUCCESS] Snapshot {snapshot_id} completed")
            return snapshot_id
        if state == "error":
            raise RuntimeError(f"Snapshot {snapshot_id} entered error state")
        time.sleep(3)


def register_ami(snapshot_id: str) -> str:
    print("==================================================")
    print("Step 3: Registering ENA-enabled AMI...")
    print("==================================================")
    ami_name = f"netkraft-ena-sharded-{int(time.time())}"
    bdm = [
        {
            "DeviceName": "/dev/sda1",
            "Ebs": {
                "SnapshotId": snapshot_id,
                "VolumeSize": 1,
                "VolumeType": "gp3",
                "DeleteOnTermination": True,
            },
        }
    ]
    reg_out = run_cmd(
        [
            "aws",
            "ec2",
            "register-image",
            "--name",
            ami_name,
            "--description",
            "NetKraft multi-queue ENA validation image",
            "--architecture",
            "x86_64",
            "--virtualization-type",
            "hvm",
            "--boot-mode",
            "legacy-bios",
            "--root-device-name",
            "/dev/sda1",
            "--ena-support",
            "--block-device-mappings",
            json.dumps(bdm),
            "--region",
            AWS_REGION,
            "--output",
            "json",
        ]
    )
    ami_id = json.loads(reg_out)["ImageId"]
    while True:
        state = run_cmd(
            [
                "aws",
                "ec2",
                "describe-images",
                "--image-ids",
                ami_id,
                "--region",
                AWS_REGION,
                "--query",
                "Images[0].State",
                "--output",
                "text",
            ]
        )
        if state == "available":
            print(f"[SUCCESS] AMI {ami_id} available")
            return ami_id
        if state == "failed":
            raise RuntimeError(f"AMI {ami_id} registration failed")
        time.sleep(3)


def wait_for_ip_free(ip: str):
    for _ in range(36):
        out = run_cmd(
            [
                "aws",
                "ec2",
                "describe-network-interfaces",
                "--filters",
                f"Name=addresses.private-ip-address,Values={ip}",
                "--query",
                "NetworkInterfaces[].NetworkInterfaceId",
                "--region",
                AWS_REGION,
                "--output",
                "json",
            ]
        )
        enis = json.loads(out) if out else []
        if not enis:
            return
        print(f"[INFO] Waiting for private IP {ip} (ENIs {enis})...")
        time.sleep(5)
    raise RuntimeError(f"Private IP {ip} stayed bound")


def launch_instance(
    image_id: str, itype: str, priv_ip: str, name_tag: str, user_data: str = None
):
    wait_for_ip_free(priv_ip)
    cmd = [
        "aws",
        "ec2",
        "run-instances",
        "--image-id",
        image_id,
        "--instance-type",
        itype,
        "--security-group-ids",
        SG_ID,
        "--subnet-id",
        SUBNET_ID,
        "--private-ip-address",
        priv_ip,
        "--count",
        "1",
        "--tag-specifications",
        f"ResourceType=instance,Tags=[{{Key=Name,Value={name_tag}}}]",
        "--region",
        AWS_REGION,
        "--output",
        "json",
    ]
    if user_data is not None:
        cmd.extend(["--user-data", user_data])

    out = run_cmd(cmd)
    iid = json.loads(out)["Instances"][0]["InstanceId"]
    print(f"[SUCCESS] Launched {name_tag}: {iid} ({itype} at {priv_ip})")

    for _ in range(60):
        desc = run_cmd(
            [
                "aws",
                "ec2",
                "describe-instances",
                "--instance-ids",
                iid,
                "--region",
                AWS_REGION,
                "--output",
                "json",
            ]
        )
        inst = json.loads(desc)["Reservations"][0]["Instances"][0]
        state = inst["State"]["Name"]
        pub_ip = inst.get("PublicIpAddress", "")
        if state == "running" and pub_ip:
            print(f"[INFO] {name_tag} ({iid}) running, public_ip={pub_ip}")
            return iid, pub_ip
        time.sleep(3)
    raise RuntimeError(f"Instance {iid} did not reach running with public IP")


def build_client_user_data() -> str:
    b64_script = base64.b64encode(CLIENT_VALIDATE_PY.encode("utf-8")).decode("ascii")
    return f"""#!/bin/bash
set -e
exec > >(tee -a /root/diag.txt) 2>&1

echo "=== CLIENT_START $(date) target={TARGET_PRIVATE_IP}:8080 ==="
cd /root
nohup python3 -m http.server 80 >/root/httpd.log 2>&1 &
echo "HTTPD_STARTED $(date)"

echo "{b64_script}" | base64 -d > /root/validate_client.py
chmod +x /root/validate_client.py

UK_OK=0
for i in $(seq 1 30); do
    CODE=$(curl -s -o /dev/null --max-time 2 -w "%{{http_code}}" http://{TARGET_PRIVATE_IP}:8080/ || echo "000")
    if [ "$CODE" = "200" ]; then
        UK_OK=1
        echo "TARGET_READY code=200 try=$i $(date)"
        break
    fi
    if [ $((i % 5)) -eq 0 ] || [ "$i" = "1" ]; then
        echo "CURL_TRY i=$i code=$CODE $(date)"
    fi
    sleep 2
done

if [ "$UK_OK" != "1" ]; then
    echo "GATE_FAIL: target did not answer HTTP 200"
    ip -4 addr show || true
    ip neigh show || true
    curl -sv --max-time 3 http://{TARGET_PRIVATE_IP}:8080/ 2>&1 || true
    echo '{{"errors_count": 1, "errors": ["target_health_timeout"]}}' > /root/result.json
    echo "ALL_DONE"
    exit 0
fi

python3 /root/validate_client.py {TARGET_PRIVATE_IP} 8080 || echo "VALIDATE_RC=$?"
echo "PHASE_AB_DONE $(date)"

# TX saturation burst (ticket 85f7fd8cdb gate): 96 persistent connections
# against the two-shard target. wrk keeps connections alive, so the request
# rate stays high and the TX ring sees its worst case.
set +e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/tmp/apt.log 2>&1
apt-get install -y -qq wrk tcpdump ethtool >>/tmp/apt.log 2>&1
WRK_BIN=$(command -v wrk || echo "")
if [ -z "$WRK_BIN" ]; then
    echo "WRK_MISSING $(date)"
    tail -5 /tmp/apt.log
else
    echo "BURST_IDLE_BEFORE $(date)"
    sleep 25
    echo "BURST_START $(date)"
    "$WRK_BIN" -t4 -c96 -d60s --latency http://{TARGET_PRIVATE_IP}:8080/ 2>&1
    echo "BURST_RC=$?"
    echo "BURST_END $(date)"
    sleep 25
    echo "BURST_IDLE_AFTER $(date)"
fi
echo "ALL_DONE"
"""


def fetch_http_text(url: str, timeout: int = 5) -> str:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def monitor_run(
    target_id: str,
    client_pub_ip: str,
    build_dir: Path,
    timeout_s: int = 300,
) -> tuple[str, dict, str]:
    print("==================================================")
    print(f"Step 6: Monitoring target {target_id} and client {client_pub_ip}...")
    print("==================================================")
    start = time.time()
    deadline = start + timeout_s
    last_diag = ""
    last_console = ""
    last_console_poll = 0.0
    result = {}

    while time.time() < deadline:
        now = time.time()
        elapsed = now - start

        if elapsed >= 45 and (now - last_console_poll) >= 30:
            last_console_poll = now
            ctext = get_console_log(target_id)
            if ctext and len(ctext) >= len(last_console):
                new_part = ctext[len(last_console) :]
                for line in new_part.splitlines():
                    print(f"[CONSOLE] {line}")
                last_console = ctext
                (build_dir / "target_console.log").write_text(ctext, encoding="utf-8")

        try:
            diag = fetch_http_text(f"http://{client_pub_ip}/diag.txt", timeout=5)
            if diag != last_diag:
                new_part = (
                    diag[len(last_diag) :] if diag.startswith(last_diag) else diag
                )
                for line in new_part.splitlines():
                    print(f"[CLIENT] {line}")
                last_diag = diag
                (build_dir / "client_diag.txt").write_text(diag, encoding="utf-8")
            if "ALL_DONE" in diag:
                print("[SUCCESS] Client finished validation")
                res_txt = fetch_http_text(
                    f"http://{client_pub_ip}/result.json", timeout=5
                )
                result = json.loads(res_txt)
                (build_dir / "client_result.json").write_text(
                    json.dumps(result, indent=2), encoding="utf-8"
                )
                return diag, result, last_console
        except Exception as exc:
            if int(elapsed) % 30 < 5:
                print(f"[INFO] Waiting for client HTTP ({int(elapsed)}s): {exc}")

        time.sleep(5)

    raise RuntimeError(f"Client validation timed out after {timeout_s}s")


def get_console_log(instance_id: str) -> str:
    for extra in (["--latest"], []):
        res = subprocess.run(
            [
                "aws",
                "ec2",
                "get-console-output",
                "--instance-id",
                instance_id,
                *extra,
                "--region",
                AWS_REGION,
                "--output",
                "json",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if res.returncode != 0 or not res.stdout.strip():
            continue
        data = json.loads(res.stdout)
        output = data.get("Output", "") or ""
        if output:
            return output
    return ""


def cleanup_resources(instance_ids, ami_id, snapshot_id):
    print("==================================================")
    print("Step 7: Cleaning up temporary AWS resources...")
    print("==================================================")
    active_ids = [i for i in instance_ids if i]
    if active_ids:
        try:
            run_cmd(
                ["aws", "ec2", "terminate-instances", "--instance-ids"]
                + active_ids
                + ["--region", AWS_REGION]
            )
            for _ in range(100):
                out = run_cmd(
                    ["aws", "ec2", "describe-instances", "--instance-ids"]
                    + active_ids
                    + [
                        "--query",
                        "Reservations[].Instances[].State.Name",
                        "--region",
                        AWS_REGION,
                        "--output",
                        "json",
                    ]
                )
                states = json.loads(out)
                if all(s == "terminated" for s in states):
                    print(f"[SUCCESS] Terminated instances: {active_ids}")
                    break
                time.sleep(3)
        except Exception as exc:
            print(f"[WARN] Instance termination error: {exc}")

    if ami_id:
        try:
            run_cmd(
                [
                    "aws",
                    "ec2",
                    "deregister-image",
                    "--image-id",
                    ami_id,
                    "--region",
                    AWS_REGION,
                ]
            )
            print(f"[SUCCESS] Deregistered AMI: {ami_id}")
        except Exception as exc:
            print(f"[WARN] AMI deregister error: {exc}")

    if snapshot_id:
        for attempt in range(10):
            try:
                run_cmd(
                    [
                        "aws",
                        "ec2",
                        "delete-snapshot",
                        "--snapshot-id",
                        snapshot_id,
                        "--region",
                        AWS_REGION,
                    ]
                )
                print(f"[SUCCESS] Deleted snapshot: {snapshot_id}")
                break
            except Exception as exc:
                if attempt < 9:
                    print(
                        f"[WARN] Snapshot delete attempt {attempt + 1} failed ({exc}), retrying in 5s..."
                    )
                    time.sleep(5)
                else:
                    print(f"[WARN] Snapshot delete error: {exc}")


def verify_gates(console_log: str, result: dict) -> list[str]:
    failures = []

    required_lines = [
        "NETKRAFT ENA ONLINE cpu0=1 cpu1=1",
        "NETKRAFT BRIDGE SHARDS OK",
        "NETKRAFT SHARD 1 READY cpu=1 qid=1",
        "NETKRAFT SHARD 0 READY cpu=0 qid=0",
        "NETKRAFT ENA READY http:8080 shards=2 smp=1",
        "NETKRAFT STATS ",
    ]
    for marker in required_lines:
        if marker not in console_log:
            failures.append(f"missing console marker: {marker!r}")

    if "NETKRAFT ENA FAIL" in console_log:
        failures.append("console contains error marker 'NETKRAFT ENA FAIL'")

    bad_markers = [
        "ASSERT",
        "PANIC",
        "triple",
        "resetting device",
        "UK_CRASH",
        "Page fault",
        "General protection",
    ]
    for bad in bad_markers:
        if bad.lower() in console_log.lower():
            failures.append(f"console contains error marker {bad!r}")

    if "ioerr=0" not in console_log:
        failures.append("console lacks ioerr=0")

    stats_lines = [ln for ln in console_log.splitlines() if "NETKRAFT STATS " in ln]
    if not stats_lines:
        failures.append("missing NETKRAFT STATS summary line")
    else:
        m_sync = re.search(r"arp_sync=(\d+)", stats_lines[-1])
        if not m_sync or int(m_sync.group(1)) <= 0:
            failures.append(f"s1.arp_sync not > 0 in {stats_lines[-1]!r}")

    if result.get("phase_a_ok") != 120:
        failures.append(f"phase_a_ok={result.get('phase_a_ok')} != 120")
    if result.get("phase_b_ok") != 240:
        failures.append(f"phase_b_ok={result.get('phase_b_ok')} != 240")
<<<<<<< BEGIN MERGE CONFLICT: local copy shown first <<<<<<<<<<<< (line 989)
        for ln in (result.get("wire_bad_sample") or [])[:8]:
            failures.append(f"bad frame: {ln}")
    if result.get("errors_count", 1) != 0:
####### SUGGESTED CONFLICT RESOLUTION follows ###################
        for ln in (result.get("wire_bad_sample") or [])[:8]:
            failures.append(f"bad frame: {ln}")
    # Multi-KB segments plus checksum-clean wire capture, ticket f68a61f8b4.
    if result.get("phase_c_ok") != 24:
        failures.append(f"phase_c_ok={result.get('phase_c_ok')} != 24")
    if result.get("wire_check") != "ran":
        failures.append(f"wire_check={result.get('wire_check')!r} != 'ran'")
    if not result.get("wire_pkts", 0) > 0:
        failures.append(f"wire_pkts={result.get('wire_pkts')} not > 0")
    if result.get("wire_bad_csum", 1) != 0:
        failures.append(f"wire_bad_csum={result.get('wire_bad_csum')} != 0")
    if result.get("errors_count", 1) != 0:
||||||| COMMON ANCESTOR content follows ||||||||||||||||||||||||| (line 819)
    if result.get("errors_count", 1) != 0:
======= MERGED IN content follows =============================== (line 917)
    # Multi-KB segments plus checksum-clean wire capture, ticket f68a61f8b4.
    if result.get("phase_c_ok") != 24:
        failures.append(f"phase_c_ok={result.get('phase_c_ok')} != 24")
    if result.get("wire_check") != "ran":
        failures.append(f"wire_check={result.get('wire_check')!r} != 'ran'")
    if not result.get("wire_pkts", 0) > 0:
        failures.append(f"wire_pkts={result.get('wire_pkts')} not > 0")
    if result.get("wire_bad_csum", 1) != 0:
        failures.append(f"wire_bad_csum={result.get('wire_bad_csum')} != 0")
    if result.get("errors_count", 1) != 0:
>>>>>>> END MERGE CONFLICT >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>
        failures.append(
            f"errors_count={result.get('errors_count')} errors={result.get('errors')}"
        )
    if result.get("affinity_violations", 1) != 0:
        failures.append(f"affinity_violations={result.get('affinity_violations')}")
    if result.get("shards_seen") != [0, 1]:
        failures.append(f"shards_seen={result.get('shards_seen')} != [0, 1]")
    if result.get("cpus_seen") != [0, 1]:
        failures.append(f"cpus_seen={result.get('cpus_seen')} != [0, 1]")

    counts = result.get("shard_conn_counts", {})
    total_conns = sum(counts.values())
    if total_conns > 0:
        for sid in ("0", "1"):
            share = counts.get(sid, 0) / total_conns
            if share < 0.15:
                failures.append(f"shard {sid} share {share:.3f} < 0.15")
    else:
        failures.append("total_conns == 0")

    return failures


STATS_RE = re.compile(r"NETKRAFT STATS s0\((?P<s0>[^)]*)\) s1\((?P<s1>[^)]*)\)")


def stats_rows(console_log):
    """Cumulative TX frames and served requests from each STATS line."""
    rows = []
    for line in console_log.splitlines():
        m = STATS_RE.search(line)
        if not m:
            continue

        def num(part, key):
            hit = re.search(rf"[^a-z_]{key}=(\d+)", " " + part)
            return int(hit.group(1)) if hit else 0

        rows.append(
            {
                "tx": num(m.group("s0"), "tx") + num(m.group("s1"), "tx"),
                "http": num(m.group("s0"), "http_ok") + num(m.group("s1"), "http_ok"),
            }
        )
    return rows


def report_tx_ratio(console_log, min_req=200):
    """TX frames per served request over the busy intervals. Prints every
    interval so the record shows the steady state, not one average."""
    rows = stats_rows(console_log)
    busy_tx = 0
    busy_http = 0
    for a, b in zip(rows, rows[1:]):
        d_tx = b["tx"] - a["tx"]
        d_http = b["http"] - a["http"]
        if d_http > 0:
            print(f"[STATS] interval tx={d_tx} req={d_http} ratio={d_tx / d_http:.3f}")
        if d_http >= min_req:
            busy_tx += d_tx
            busy_http += d_http
    if busy_http == 0:
        return (float("nan"), 0, 0)
    return (busy_tx / busy_http, busy_tx, busy_http)


PROF_RE = re.compile(r"NETKRAFT PROF s0\((?P<s0>[^)]*)\) s1\((?P<s1>[^)]*)\)")


def report_prof_shares(console_log, min_req=1000):
    """Bucket shares of pump cycles over the load window.

    Walks the console log in order. Each 5 s block prints a STATS line
    then a PROF line, so a PROF line inherits the request delta of the
    STATS line just before it. An interval counts only when that delta is
    at least min_req, so the shares reflect the c=96 burst, when many
    timers are armed and many descriptors are open, not idle polls where
    every scan was cheap in the old code too. Returns
    (tmr_share, scan_share, busy_total). A share is None when no PROF
    interval is busy: the plain build reports 0 cycles from
    netkraft_ena_get_prof, so total stays 0 and the caller skips the
    gates. Only a -d-version=ProfRdtsc build has a nonzero total.
    scan_share pairs the ticket 583967efd0 buckets: rdy is
    deliverReadiness, hscan is the app event-gate scan."""

    def num(part, key):
        hit = re.search(rf"[^a-z_]{key}=(\d+)", " " + part)
        return int(hit.group(1)) if hit else 0

    last_stats = None
    prev_stats = None
    prev_prof = None
    busy_tmr = 0
    busy_scan = 0
    busy_total = 0
    for line in console_log.splitlines():
        sm = STATS_RE.search(line)
        if sm:
            last_stats = num(sm.group("s0"), "http_ok") + num(sm.group("s1"), "http_ok")
        pm = PROF_RE.search(line)
        if not pm:
            continue
        s0, s1 = pm.group("s0"), pm.group("s1")
        keys = ("rx", "tmr", "http", "rdy", "hscan", "other", "total")
        prof = {k: num(s0, k) + num(s1, k) for k in keys}
        if prev_prof and prev_stats is not None and last_stats is not None:
            d_total = prof["total"] - prev_prof["total"]
            d_tmr = prof["tmr"] - prev_prof["tmr"]
            d_scan = prof["rdy"] + prof["hscan"]
            d_scan -= prev_prof["rdy"] + prev_prof["hscan"]
            d_req = last_stats - prev_stats
            if d_total > 0:
                busy = " [busy]" if d_req >= min_req else ""
                print(
                    f"[PROF] interval tmr={d_tmr} scan={d_scan} total={d_total} "
                    f"tmr_share={d_tmr / d_total:.4f} "
                    f"scan_share={d_scan / d_total:.4f}{busy}"
                )
            if d_req >= min_req and d_total > 0:
                busy_tmr += d_tmr
                busy_scan += d_scan
                busy_total += d_total
        prev_prof = prof
        prev_stats = last_stats
    if busy_total == 0:
        return (None, None, 0)
    return (busy_tmr / busy_total, busy_scan / busy_total, busy_total)


def main():
    parser = argparse.ArgumentParser(
        description="Validate NetKraft multi-queue ENA on EC2."
    )
    parser.add_argument(
        "--build-dir",
        default=str(Path(__file__).resolve().parents[2] / "build" / "ena-sharded"),
        help="Path to build/ena-sharded directory",
    )
    args = parser.parse_args()

    build_dir = Path(args.build_dir).resolve()
    kernel_path = build_dir / "ena-sharded_qemu-x86_64"
    if not kernel_path.exists():
        raise FileNotFoundError(f"Missing kernel binary: {kernel_path}")

    # The guest configures itself from the LOCAL_IP constant in
    # samples/ena-sharded/guest_ena.d. It answers nothing else, so a
    # different target IP produces a silent health timeout, not a
    # useful signal. Keep the two values in step.
    guest_local_ip = "172.31.16.153"
    if TARGET_PRIVATE_IP != guest_local_ip:
        raise RuntimeError(
            f"TARGET_PRIVATE_IP={TARGET_PRIVATE_IP} does not match the "
            f"guest LOCAL_IP={guest_local_ip}. The kernel only answers "
            "its compiled-in address. Launch on the compiled-in IP or "
            "rebuild the kernel with a matching LOCAL_IP."
        )

    snapshot_id = None
    ami_id = None
    target_id = None
    client_id = None
    console_log = ""
    diag = ""
    result = {}

    try:
        disk_raw = create_bootable_disk(kernel_path, build_dir)
        snapshot_id = upload_ebs_snapshot(disk_raw, build_dir)
        ami_id = register_ami(snapshot_id)

        print("==================================================")
        print(
            f"Step 4: Launching target ({INSTANCE_TYPE}) and client ({CLIENT_INSTANCE_TYPE})..."
        )
        print("==================================================")
        target_id, target_pub = launch_instance(
            ami_id, INSTANCE_TYPE, TARGET_PRIVATE_IP, "netkraft-ena-sharded-target"
        )
        client_id, client_pub = launch_instance(
            UBUNTU_AMI,
            CLIENT_INSTANCE_TYPE,
            CLIENT_PRIVATE_IP,
            "netkraft-ena-sharded-client",
            user_data=build_client_user_data(),
        )
        print(f"[INFO] Target public={target_pub}, Client public={client_pub}")

        diag, result, console_log = monitor_run(
            target_id, client_pub, build_dir, timeout_s=700
        )
        print("[INFO] Waiting 6s for final NETKRAFT STATS console flush...")
        time.sleep(6)
        latest_console = get_console_log(target_id)
        if len(latest_console) >= len(console_log):
            console_log = latest_console
    finally:
        if target_id:
            try:
                final_console = get_console_log(target_id)
                if not console_log and not final_console:
                    for attempt in range(4):
                        time.sleep(10)
                        final_console = get_console_log(target_id)
                        if final_console:
                            break
                if final_console and len(final_console) >= len(console_log):
                    console_log = final_console
            except Exception as exc:
                print(f"[WARN] Final console capture failed: {exc}")
            if console_log:
                (build_dir / "target_console.log").write_text(
                    console_log, encoding="utf-8"
                )
                print(
                    f"[INFO] Saved {len(console_log)} bytes to {build_dir / 'target_console.log'}"
                )
        if diag:
            (build_dir / "client_diag.txt").write_text(diag, encoding="utf-8")
        if result:
            (build_dir / "client_result.json").write_text(
                json.dumps(result, indent=2), encoding="utf-8"
            )
        cleanup_resources([target_id, client_id], ami_id, snapshot_id)

    (build_dir / "target_console.log").write_text(console_log, encoding="utf-8")
    (build_dir / "client_diag.txt").write_text(diag, encoding="utf-8")
    (build_dir / "client_result.json").write_text(
        json.dumps(result, indent=2), encoding="utf-8"
    )

    print("==================================================")
    print("Client Result Summary:")
    print(json.dumps(result, indent=2))
    print("==================================================")

    failures = verify_gates(console_log, result)
    ratio, busy_tx, busy_http = report_tx_ratio(console_log)
    print(
        f"[INFO] Busy-window TX frames={busy_tx} requests={busy_http} ratio={ratio:.3f}"
    )
    if busy_http == 0:
        failures.append("no busy STATS interval: the burst produced no measured load")
    elif ratio > 1.35:
        failures.append(f"TX frames per request {ratio:.3f} exceeds the 1.35 target")
    tmr_share, scan_share, busy_total = report_prof_shares(console_log)
    if tmr_share is None:
        print("[INFO] No PROF cycles in the console: plain build, prof gates idle")
    else:
        print(
            f"[INFO] Busy-window timer bucket {tmr_share * 100:.2f}% of "
            f"{busy_total} pump cycles"
        )
        print(
            f"[INFO] Busy-window ready+app-scan bucket {scan_share * 100:.2f}% "
            "of pump cycles"
        )
        if tmr_share > 0.01:
            failures.append(
                f"Timer bucket is {tmr_share * 100:.2f}% of pump cycles, "
                "above the 1% target"
            )
        if scan_share > 0.02:
            failures.append(
                f"Ready+app-scan bucket is {scan_share * 100:.2f}% of pump "
                "cycles, above the 2% target"
            )
    if failures:
        print("[FAIL] EC2 validation failed:")
        for f in failures:
            print(f"  - {f}")
        sys.exit(1)

    print("[PASS] All EC2 multi-queue ENA and per-CPU shard validation checks passed!")


if __name__ == "__main__":
    main()
