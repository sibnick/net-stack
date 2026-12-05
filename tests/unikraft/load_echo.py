#!/usr/bin/env python3
"""Acceptance criterion 1 driver [Ticket 30f5e4b2de].

Boot the pool-bound NetKraft echo guest at -smp N with the lockstat
knob on, run a mixed UDP + TCP echo load for a fixed window, then read
the auto lockstat dump from the serial log. Two runs grade
steady-state packet processing:

  * --load 0  : idle baseline, same boot path and dump delay
  * --load 30 : traffic inside the dump window

The bbuddy-family acquire delta between the two runs is what the load
alone added on top of startup/idle work.

Link: same raw-Ethernet-over-TCP socket netdev as qemu_gate.py
(4-byte big-endian length prefix + Ethernet frame).
"""

import argparse
import pathlib
import random
import select
import socket
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import qemu_gate as gate  # frame builders + checks

HOST_MAC = gate.HOST_MAC
GUEST_MAC = gate.GUEST_MAC
HOST_IP = gate.HOST_IP
GUEST_IP = gate.GUEST_IP
ECHO_PORT = gate.ECHO_PORT
IPPROTO_TCP = gate.IPPROTO_TCP
IPPROTO_UDP = gate.IPPROTO_UDP
TCP_SYN, TCP_FIN, TCP_RST, TCP_PSH, TCP_ACK = 0x02, 0x01, 0x04, 0x08, 0x10
MASK = 0xFFFFFFFF

stats = {"udp_sent": 0, "udp_echoed": 0, "tcp_established": 0,
         "tcp_echo_bytes": 0, "guest_fail": False}


def udp_dgram(sport, dport, payload):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    csum = gate.transport_checksum(HOST_IP, GUEST_IP, IPPROTO_UDP, udp)
    udp = udp[:6] + struct.pack("!H", csum) + udp[8:]
    return GUEST_MAC + HOST_MAC + b"\x08\x00" + gate._ipv4(
        udp, IPPROTO_UDP, HOST_IP, GUEST_IP)


def tcp_seg(seq, ack, flags, payload, sport):
    tcp = struct.pack("!HHIIBBHHH", sport, ECHO_PORT, seq, ack, 5 << 4,
                      flags, 64240, 0, 0) + payload
    csum = gate.transport_checksum(HOST_IP, GUEST_IP, IPPROTO_TCP, tcp)
    tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
    return GUEST_MAC + HOST_MAC + b"\x08\x00" + gate._ipv4(
        tcp, IPPROTO_TCP, HOST_IP, GUEST_IP)


def split_ipv4(frame):
    ip, ihl, total = gate.parse_ipv4(frame)
    return ip[9], ip[12:16], ip[ihl:total]


def parse_tcp(seg):
    sport, dport, seq, ack, doff_byte, flags = struct.unpack("!HHIIBB", seg[:14])
    doff = (doff_byte >> 4) * 4
    return dport, seq, ack, flags & 0x3F, seg[doff:]


def run(args):
    serial = pathlib.Path(args.serial)
    random.seed(args.seed)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    cmd = [args.qemu, "-machine", "pc,accel=" + args.accel, "-m",
           args.memory, "-smp", str(args.smp), "-display", "none",
           "-monitor", "none", "-no-reboot",
           "-serial", "file:" + str(serial), "-kernel", args.kernel,
           "-netdev", "socket,id=net0,connect=127.0.0.1:" + str(port),
           "-device",
           "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56"]
    serial.write_bytes(b"")
    log = open(args.log, "w")
    print("QEMU: " + " ".join(cmd), file=log, flush=True)
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log,
                            stderr=subprocess.STDOUT)

    def guest_text():
        try:
            return serial.read_bytes().decode("utf-8", "replace")
        except FileNotFoundError:
            return ""

    def guest_alive():
        if proc.poll() is not None:
            raise RuntimeError("QEMU exited: %d" % proc.returncode)
        if b"NETKRAFT FAIL" in serial.read_bytes():
            stats["guest_fail"] = True
            raise RuntimeError("guest reported NETKRAFT FAIL")

    conn = [None]
    tx_lock = threading.Lock()

    def send_frame(frame):
        with tx_lock:
            conn[0].sendall(struct.pack("!I", len(frame)) + frame)

    def recv_exact(length, deadline):
        data = b""
        while len(data) < length:
            if time.monotonic() > deadline:
                return None
            r, _, _ = select.select([conn[0]], [], [], 0.2)
            if not r:
                continue
            part = conn[0].recv(length - len(data))
            if not part:
                return None
            data += part
        return data

    def recv_frame(deadline):
        raw = recv_exact(4, deadline)
        if raw is None:
            return None
        length = struct.unpack("!I", raw)[0]
        if not 14 <= length <= 2048:
            return None
        return recv_exact(length, deadline)

    conns = {}

    def conn_open(sport):
        conns[sport] = {"seq": 1000 + sport, "ack": 0, "state": "syn",
                        "txseq": 1000 + sport, "txseq_end": 1000 + sport}
        send_frame(tcp_seg(conns[sport]["seq"], 0, TCP_SYN, b"", sport))

    def handle(frame):
        try:
            proto, src, body = split_ipv4(frame)
        except RuntimeError:
            return
        if src != GUEST_IP:
            return
        if proto == IPPROTO_UDP and len(body) >= 8:
            dport = struct.unpack("!H", body[2:4])[0]
            if dport == args.udp_host_port:
                stats["udp_echoed"] += 1
        elif proto == IPPROTO_TCP and len(body) >= 20:
            our_port, seq, ack, flags, payload = parse_tcp(body)
            c = conns.get(our_port)
            if c is None:
                return
            if flags & TCP_RST:
                c["state"] = "reset"
                return
            if c["state"] == "syn" and (flags & (TCP_SYN | TCP_ACK)) \
                    == (TCP_SYN | TCP_ACK):
                c["ack"] = (seq + 1) & MASK
                c["state"] = "established"
                stats["tcp_established"] += 1
                send_frame(tcp_seg((c["seq"] + 1) & MASK, c["ack"],
                                   TCP_ACK, b"", our_port))
                d = bytes(random.getrandbits(8) for _ in range(args.tcp_mss))
                c["txseq"] = (c["seq"] + 1) & MASK
                c["txseq_end"] = (c["txseq"] + len(d)) & MASK
                send_frame(tcp_seg(c["txseq"], c["ack"],
                                   TCP_PSH | TCP_ACK, d, our_port))
            elif c["state"] == "established":
                if payload:
                    stats["tcp_echo_bytes"] += len(payload)
                    c["ack"] = (seq + len(payload)) & MASK
                    d = bytes(random.getrandbits(8)
                              for _ in range(args.tcp_mss))
                    c["txseq"] = c["txseq_end"]
                    c["txseq_end"] = (c["txseq"] + len(d)) & MASK
                    send_frame(tcp_seg(c["txseq"], c["ack"],
                                       TCP_PSH | TCP_ACK, d, our_port))

    deadline_ready = time.monotonic() + args.boot_timeout
    while b"NETKRAFT READY" not in serial.read_bytes():
        guest_alive()
        if time.monotonic() > deadline_ready:
            raise RuntimeError("timeout waiting for NETKRAFT READY")
        time.sleep(0.05)

    r, _, _ = select.select([listener], [], [], args.boot_timeout)
    if not r:
        raise RuntimeError("guest never connected the socket netdev")
    conn[0], _ = listener.accept()
    conn[0].setblocking(False)

    send_frame(gate.arp_request())
    frame = recv_frame(time.monotonic() + 10)
    if frame is None:
        raise RuntimeError("no ARP reply")
    gate.check_arp(frame)
    print("arp ok", file=log, flush=True)

    stop = threading.Event()

    def udp_pump():
        seq = 0
        while not stop.is_set():
            send_frame(udp_dgram(args.udp_host_port, ECHO_PORT,
                                 gate.UDP_PAYLOAD + struct.pack("!I", seq)))
            seq += 1
            stats["udp_sent"] = seq
            time.sleep(args.udp_interval)

    threads = []
    if args.load_seconds > 0:
        t = threading.Thread(target=udp_pump, daemon=True)
        t.start()
        threads.append(t)
        for i in range(args.tcp_conns):
            conn_open(5353 + i)

    end = time.monotonic() + args.load_seconds
    while time.monotonic() < end:
        frame = recv_frame(end)
        if frame is not None:
            handle(frame)
        guest_alive()
    stop.set()
    for t in threads:
        t.join(timeout=2)

    if args.load_seconds > 0:
        drain_end = time.monotonic() + 3
        while time.monotonic() < drain_end:
            frame = recv_frame(drain_end)
            if frame is not None:
                handle(frame)

    dump_deadline = time.monotonic() + args.dump_wait
    while "end =====" not in guest_text():
        try:
            guest_alive()
        except RuntimeError:
            break
        if time.monotonic() > dump_deadline:
            break
        time.sleep(0.5)
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    conn[0].close()
    log.close()

    text = guest_text()
    crash = sum(text.count(m) for m in
                ("Assertion failure", "Unikraft Crash", "panic", "CRIT:"))
    print("=== AC1 verdict ===")
    print("load_seconds=%d smp=%d udp_sent=%d udp_echoed=%d "
          "tcp_established=%d tcp_echo_bytes=%d" %
          (args.load_seconds, args.smp, stats["udp_sent"],
           stats["udp_echoed"], stats["tcp_established"],
           stats["tcp_echo_bytes"]))
    print("serial crash-markers=%d guest_fail=%s" %
          (crash, stats["guest_fail"]))
    for line in text.splitlines():
        if "lockstat" in line:
            print(line)
    return 0 if crash == 0 and not stats["guest_fail"] else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--serial", required=True)
    ap.add_argument("--log", default="ac1-driver.log")
    ap.add_argument("--smp", type=int, default=4)
    ap.add_argument("--accel", default="tcg")
    ap.add_argument("--memory", default="512M")
    ap.add_argument("--load", type=int, default=30, dest="load_seconds")
    ap.add_argument("--tcp-conns", type=int, default=4)
    ap.add_argument("--tcp-mss", type=int, default=64)
    ap.add_argument("--udp-interval", type=float, default=0.002)
    ap.add_argument("--udp-host-port", type=int, default=4242)
    ap.add_argument("--boot-timeout", type=int, default=60)
    ap.add_argument("--dump-wait", type=int, default=90)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    return run(ap.parse_args())


if __name__ == "__main__":
    sys.exit(main())
