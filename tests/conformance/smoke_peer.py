#!/usr/bin/env python3
"""Peer checks for the tapnet smoke gate (ticket 729b145583).

Runs INSIDE the harness container against the NetKraft runner on the
shared tap interface. The container kernel owns the interface side;
this script is the external peer. Checks, in order:

1. ARP: an AF_PACKET who-has for the stack address must be answered
   by the stack (this is NetKraft's own ARP responder on the wire).
2. TCP echo on port 7 through the kernel TCP stack.
3. UDP echo on port 7.
4. HTTP responder on port 80 (the tcpreq ALP shape).

One PASS line per check, then SMOKE PASS. Any failure exits nonzero.
"""

import socket
import struct
import sys
import time

IFACE = "nktap0"
STACK_IP = sys.argv[1] if len(sys.argv) > 1 else "10.88.0.2"
STACK_IP6 = sys.argv[2] if len(sys.argv) > 2 else ""
PEER_IP = "10.88.0.1"
PEER_MAC = None  # learned from the interface below
ETH_P_ARP = 0x0806


def peer_mac():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        import fcntl

        info = fcntl.ioctl(
            s.fileno(),
            0x8927,  # SIOCGIFHWADDR
            struct.pack("256s", IFACE.encode()[:15]),
        )
        return info[18:24]
    finally:
        s.close()


def arp_probe():
    """Send who-has STACK_IP, expect a reply from the stack."""
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
    raw.bind((IFACE, ETH_P_ARP))
    mymac = peer_mac()
    sender_ip = socket.inet_aton(PEER_IP)
    target_ip = socket.inet_aton(STACK_IP)
    request = struct.pack("!6s6sHHHBBH", b"\xff" * 6, mymac, 0x0806, 1, 0x0800, 6, 4, 1)
    request += mymac + sender_ip + b"\x00" * 6 + target_ip
    deadline = time.time() + 5.0
    while time.time() < deadline:
        # A bound AF_PACKET socket sends on the bound interface; the
        # destination MAC lives in the frame itself. Passing an AF_PACKET
        # address tuple to send() is version-sensitive on CPython and
        # rejected by the 3.12.16 pin in this image.
        raw.send(request)
        raw.settimeout(1.0)
        try:
            data, _ = raw.recvfrom(2048)
        except socket.timeout:
            continue
        if len(data) < 42:
            continue
        if data[12:14] != b"\x08\x06":
            continue
        opcode = struct.unpack("!H", data[20:22])[0]
        spa = socket.inet_ntoa(data[28:32])
        if opcode == 2 and spa == STACK_IP:
            print(f"PASS arp: {STACK_IP} answered by {data[22:28].hex(':')}")
            raw.close()
            return
    raw.close()
    raise AssertionError(f"no ARP reply from {STACK_IP}")


def tcp_echo():
    payload = b"tapnet-smoke-echo-7"
    with socket.create_connection((STACK_IP, 7), timeout=10) as s:
        s.sendall(payload)
        got = b""
        deadline = time.time() + 10.0
        while got != payload and time.time() < deadline:
            chunk = s.recv(len(payload) - len(got))
            if not chunk:
                break
            got += chunk
    if got != payload:
        raise AssertionError(f"tcp echo got {got!r}, want {payload!r}")
    print("PASS tcp-echo: port 7 echoed through the stack")


def udp_echo():
    payload = b"tapnet-smoke-udp-7"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(10)
    try:
        for _ in range(3):  # retry covers the ARP-learning round trip
            s.sendto(payload, (STACK_IP, 7))
            try:
                got, _ = s.recvfrom(4096)
                if got == payload:
                    print("PASS udp-echo: port 7 echoed through the stack")
                    return
            except socket.timeout:
                continue
        raise AssertionError("udp echo mismatch or timeout")
    finally:
        s.close()


def http_ok():
    with socket.create_connection((STACK_IP, 80), timeout=10) as s:
        s.sendall(b"GET /status HTTP/1.1\r\nHost: netkraft\r\n\r\n")
        data = b""
        deadline = time.time() + 10.0
        while time.time() < deadline:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    if not data.startswith(b"HTTP/1.0 200 OK"):
        raise AssertionError(f"http responder replied {data[:40]!r}")
    if b"netkraft" not in data:
        raise AssertionError("http body missing")
    print("PASS http: port 80 answered 200 OK")


def tcp6_echo():
    payload = b"tapnet-smoke-tcp6-7"
    with socket.create_connection((STACK_IP6, 7), timeout=10) as s:
        s.sendall(payload)
        got = b""
        deadline = time.time() + 10.0
        while got != payload and time.time() < deadline:
            chunk = s.recv(len(payload) - len(got))
            if not chunk:
                break
            got += chunk
    if got != payload:
        raise AssertionError(f"tcp6 echo got {got!r}, want {payload!r}")
    print("PASS tcp6-echo: port 7 echoed over IPv6")


def udp6_echo():
    payload = b"tapnet-smoke-udp6-7"
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.settimeout(10)
    try:
        for _ in range(3):  # retry covers initial NDP resolution
            s.sendto(payload, (STACK_IP6, 7))
            try:
                got, _ = s.recvfrom(4096)
                if got == payload:
                    print("PASS udp6-echo: port 7 echoed over IPv6")
                    return
            except socket.timeout:
                continue
        raise AssertionError("udp6 echo mismatch or timeout")
    finally:
        s.close()


def http6_ok():
    with socket.create_connection((STACK_IP6, 80), timeout=10) as s:
        s.sendall(b"GET /status HTTP/1.1\r\nHost: netkraft\r\n\r\n")
        data = b""
        deadline = time.time() + 10.0
        while time.time() < deadline:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    if not data.startswith(b"HTTP/1.0 200 OK"):
        raise AssertionError(f"http6 responder replied {data[:40]!r}")
    if b"netkraft" not in data:
        raise AssertionError("http6 body missing")
    print("PASS http6: port 80 answered 200 OK over IPv6")


def main():
    checks = [arp_probe, tcp_echo, udp_echo, http_ok]
    if STACK_IP6:
        checks.extend([tcp6_echo, udp6_echo, http6_ok])
    failed = 0
    for check in checks:
        try:
            check()
        except Exception as exc:  # noqa: BLE001 - report every check
            failed += 1
            print(f"FAIL {check.__name__}: {exc}")
    if failed:
        print(f"SMOKE FAIL: {failed} of {len(checks)} peer checks failed")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
