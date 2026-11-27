#!/usr/bin/env python3
"""Boot the guest and check raw Ethernet replies through a QEMU socket."""

import argparse
import pathlib
import select
import socket
import struct
import subprocess
import sys
import time

HOST_MAC = bytes.fromhex("525500000202")
GUEST_MAC = bytes.fromhex("525400123456")
HOST_IP = bytes([10, 0, 2, 2])
GUEST_IP = bytes([10, 0, 2, 15])
PAYLOAD = b"netkraft-qemu-gate\x00\xff\x01"


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    value = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while value >> 16:
        value = (value & 0xFFFF) + (value >> 16)
    return (~value) & 0xFFFF


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def arp_request():
    return (
        b"\xff" * 6
        + HOST_MAC
        + b"\x08\x06"
        + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
        + HOST_MAC
        + HOST_IP
        + bytes(6)
        + GUEST_IP
    )


def echo_request():
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x4251, 7) + PAYLOAD
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 0x1234, 0, 64, 1, 0, HOST_IP, GUEST_IP
    )
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return GUEST_MAC + HOST_MAC + b"\x08\x00" + ip + icmp


def check_arp(frame):
    require(len(frame) >= 42, "short ARP reply")
    require(frame[:14] == HOST_MAC + GUEST_MAC + b"\x08\x06", "bad ARP Ethernet header")
    expected = (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
        + GUEST_MAC
        + GUEST_IP
        + HOST_MAC
        + HOST_IP
    )
    require(frame[14:42] == expected, "bad ARP reply fields")


def check_echo(frame):
    require(len(frame) >= 42, "short IPv4 reply")
    require(
        frame[:14] == HOST_MAC + GUEST_MAC + b"\x08\x00", "bad IPv4 Ethernet header"
    )
    ip = frame[14:]
    require(ip[0] >> 4 == 4 and (ip[0] & 15) >= 5, "bad IPv4 version or header length")
    ihl = (ip[0] & 15) * 4
    require(len(ip) >= ihl, "short IPv4 header")
    total = struct.unpack_from("!H", ip, 2)[0]
    require(ihl + 8 <= total <= len(ip), "bad IPv4 packet length")
    require(checksum(ip[:ihl]) == 0, "bad IPv4 checksum")
    require(
        ip[9] == 1 and ip[12:16] == GUEST_IP and ip[16:20] == HOST_IP,
        "bad IPv4 protocol or addresses",
    )
    require(struct.unpack_from("!H", ip, 6)[0] & 0x3FFF == 0, "fragmented IPv4 reply")
    icmp = ip[ihl:total]
    require(checksum(icmp) == 0, "bad ICMP checksum")
    require(
        icmp[:2] == b"\x00\x00" and icmp[4:] == struct.pack("!HH", 0x4251, 7) + PAYLOAD,
        "bad ICMP echo reply",
    )


def run(args, log, guest_path):
    deadline = time.monotonic() + args.timeout
    with socket.socket() as listener, guest_path.open("wb") as guest:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        cmd = [
            args.qemu,
            "-machine",
            "pc,accel=tcg",
            "-m",
            "128M",
            "-nographic",
            "-monitor",
            "none",
            "-no-reboot",
            "-kernel",
            str(args.kernel),
            "-netdev",
            f"socket,id=net0,connect=127.0.0.1:{port}",
            "-device",
            "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56",
        ]
        print("QEMU: " + " ".join(cmd), file=log, flush=True)
        proc = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=guest, stderr=subprocess.STDOUT
        )
        try:

            def wait_for(predicate, description):
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        raise RuntimeError(
                            f"QEMU exited during {description}: {proc.returncode}"
                        )
                    if b"NETKRAFT FAIL" in guest_path.read_bytes():
                        raise RuntimeError(f"guest failure during {description}")
                    if predicate():
                        return
                    time.sleep(0.02)
                raise RuntimeError(f"timeout during {description}")

            wait_for(
                lambda: bool(select.select([listener], [], [], 0)[0]), "network bind"
            )
            conn, _ = listener.accept()
            with conn:
                wait_for(
                    lambda: b"NETKRAFT READY" in guest_path.read_bytes(),
                    "guest boot and bind",
                )
                for name, request, validate in (
                    ("ARP", arp_request(), check_arp),
                    ("ICMP", echo_request(), check_echo),
                ):
                    print(f"TX {name}: {request.hex()}", file=log, flush=True)
                    conn.sendall(struct.pack("!I", len(request)) + request)

                    def read_exact(length):
                        data = b""
                        while len(data) < length:
                            wait_for(
                                lambda: bool(select.select([conn], [], [], 0)[0]),
                                name + " reply",
                            )
                            part = conn.recv(length - len(data))
                            require(bool(part), "QEMU network socket closed")
                            data += part
                        return data

                    length = struct.unpack("!I", read_exact(4))[0]
                    require(14 <= length <= 2048, "invalid Ethernet frame length")
                    frame = read_exact(length)
                    print(f"RX {name}: {frame.hex()}", file=log, flush=True)
                    validate(frame)
                    print(f"PASS {name}", file=log, flush=True)
                wait_for(lambda: True, "final guest check")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--kernel", type=pathlib.Path, required=True)
    parser.add_argument("--log-dir", type=pathlib.Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--timeout", type=float, default=30)
    args = parser.parse_args()
    args.log_dir.mkdir(parents=True, exist_ok=True)
    guest_path = args.log_dir / "guest.log"
    with (args.log_dir / "test.log").open("w") as log:
        try:
            run(args, log, guest_path)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            print(f"FAIL: {exc}", file=log, flush=True)
            print(f"FAIL: {exc}; logs: {args.log_dir}", file=sys.stderr)
            return 1
        print("PASS: QEMU ARP and ICMP gate", file=log)
    print(f"PASS: QEMU ARP and ICMP gate; logs: {args.log_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
