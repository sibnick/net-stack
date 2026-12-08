#!/usr/bin/env python3
"""QEMU DDoS priority benchmark gate for NetdevShim and netkraft.net.classify.

Replays mixed 95% low/bad UDP flood plus 5% paid UDP token echo probes against
a booted guest image with the classifier disabled (baseline) and enabled
(protected), checking 0% paid drops and paid latency/throughput bounds.
"""

import argparse
import math
import pathlib
import select
import socket
import struct
import subprocess
import sys
import time

GATE_DIR = pathlib.Path(__file__).resolve().parent
if str(GATE_DIR) not in sys.path:
    sys.path.insert(0, str(GATE_DIR))

import qemu_gate  # noqa: E402

UDP_TOKEN_VERSION = 1
UDP_TOKEN_LEN = 16
TIER_CONTROL = 1
TIER_HIGH = 2
TIER_NORMAL = 3
TIER_LOW = 4

DDOS_CTRL_PORT = 7007
DDOS_GATE_KEY_ID = 1
DDOS_GATE_KEY = b"netkraftddoskey1"

PAID_SPORT = 50001
FLOOD_SPORT_BASE = 40000
CTRL_SPORT = 59001

_MASK64 = 0xFFFFFFFFFFFFFFFF


def _rotl64(x, b):
    return ((x << b) | (x >> (64 - b))) & _MASK64


def _sip_round(v0, v1, v2, v3):
    v0 = (v0 + v1) & _MASK64
    v1 = _rotl64(v1, 13) ^ v0
    v0 = _rotl64(v0, 32)
    v2 = (v2 + v3) & _MASK64
    v3 = _rotl64(v3, 16) ^ v2
    v0 = (v0 + v3) & _MASK64
    v3 = _rotl64(v3, 21) ^ v0
    v2 = (v2 + v1) & _MASK64
    v1 = _rotl64(v1, 17) ^ v2
    v2 = _rotl64(v2, 32)
    return v0, v1, v2, v3


def siphash24(key, msg):
    """Computes standard 64-bit SipHash-2-4 matching netkraft.net.classify."""
    if len(key) != 16:
        raise ValueError("SipHash-2-4 requires a 16-byte key")
    k0, k1 = struct.unpack("<QQ", key)
    v0 = 0x736F6D6570736575 ^ k0
    v1 = 0x646F72616E646F6D ^ k1
    v2 = 0x6C7967656E657261 ^ k0
    v3 = 0x7465646279746573 ^ k1

    full_blocks = (len(msg) // 8) * 8
    for off in range(0, full_blocks, 8):
        m = struct.unpack_from("<Q", msg, off)[0]
        v3 ^= m
        v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
        v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
        v0 ^= m

    b = (len(msg) & 0xFF) << 56
    for idx, byte in enumerate(msg[full_blocks:]):
        b |= byte << (idx * 8)

    v3 ^= b
    v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
    v0 ^= b

    v2 ^= 0xFF
    for _ in range(4):
        v0, v1, v2, v3 = _sip_round(v0, v1, v2, v3)
    return (v0 ^ v1 ^ v2 ^ v3) & _MASK64


def compute_udp_token_mac(
    src_ip,
    sport,
    dst_ip,
    dport,
    ver=UDP_TOKEN_VERSION,
    tier=TIER_HIGH,
    key_id=DDOS_GATE_KEY_ID,
    ts_sec=1,
    key=DDOS_GATE_KEY,
):
    """Computes the 64-bit MAC covering the canonical flow tuple and metadata."""
    msg = struct.pack(
        "!4s4sHHBBHI",
        src_ip,
        dst_ip,
        sport,
        dport,
        ver,
        tier,
        key_id,
        ts_sec,
    )
    return siphash24(key, msg)


def build_udp_token(
    src_ip,
    sport,
    dst_ip,
    dport,
    tier=TIER_HIGH,
    key_id=DDOS_GATE_KEY_ID,
    ts_sec=1,
    key=DDOS_GATE_KEY,
):
    """Encodes the 16-byte Phase 1 UDP fast-path token."""
    mac = compute_udp_token_mac(
        src_ip,
        sport,
        dst_ip,
        dport,
        ver=UDP_TOKEN_VERSION,
        tier=tier,
        key_id=key_id,
        ts_sec=ts_sec,
        key=key,
    )
    return struct.pack("!BBHIQ", UDP_TOKEN_VERSION, tier, key_id, ts_sec, mac)


def _udp_frame(payload, sport, dport=qemu_gate.ECHO_PORT):
    body = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    csum = qemu_gate.transport_checksum(
        qemu_gate.HOST_IP, qemu_gate.GUEST_IP, qemu_gate.IPPROTO_UDP, body
    )
    if csum == 0:
        csum = 0xFFFF
    body = body[:6] + struct.pack("!H", csum) + body[8:]
    return (
        qemu_gate.GUEST_MAC
        + qemu_gate.HOST_MAC
        + b"\x08\x00"
        + qemu_gate._ipv4(
            body, qemu_gate.IPPROTO_UDP, qemu_gate.HOST_IP, qemu_gate.GUEST_IP
        )
    )


def paid_udp_echo_request(
    seq,
    sport=PAID_SPORT,
    ts_sec=1,
    key_id=DDOS_GATE_KEY_ID,
    key=DDOS_GATE_KEY,
    tier=TIER_HIGH,
):
    """Builds a valid tokenized paid UDP echo frame."""
    tok = build_udp_token(
        qemu_gate.HOST_IP,
        sport,
        qemu_gate.GUEST_IP,
        qemu_gate.ECHO_PORT,
        tier=tier,
        key_id=key_id,
        ts_sec=ts_sec,
        key=key,
    )
    return _udp_frame(tok + struct.pack("!I", seq) + b"PAID", sport, qemu_gate.ECHO_PORT)


def flood_udp_frame(seq, sport_base=FLOOD_SPORT_BASE, forged=False):
    """Builds an untokened low-tier or forged-MAC drop UDP flood frame."""
    sport = sport_base + (seq % 1000)
    if forged:
        payload = struct.pack("!BBHIQ", UDP_TOKEN_VERSION, TIER_HIGH, DDOS_GATE_KEY_ID, 1, 0)
        payload += struct.pack("!I", seq)
    else:
        payload = struct.pack("!BBHII", 0, TIER_LOW, 0, seq, 0)
    return _udp_frame(payload, sport, qemu_gate.ECHO_PORT)


def ddos_ctrl_packet(enabled, load_level=2, ts_sec=1, sport=CTRL_SPORT, key=DDOS_GATE_KEY):
    """Builds an authenticated UDP control frame for guest.d port 7007."""
    tok = build_udp_token(
        qemu_gate.HOST_IP,
        sport,
        qemu_gate.GUEST_IP,
        DDOS_CTRL_PORT,
        tier=TIER_CONTROL,
        key_id=DDOS_GATE_KEY_ID,
        ts_sec=ts_sec,
        key=key,
    )
    cmd = b"O" if enabled else b"F"
    return _udp_frame(tok + cmd + bytes([load_level & 0x03]), sport, DDOS_CTRL_PORT)


def parse_udp_echo_reply(frame):
    """Extracts (src_port, dst_port, payload) from a guest UDP reply frame."""
    ip, ihl, total = qemu_gate.parse_ipv4(frame)
    qemu_gate.require(ip[9] == qemu_gate.IPPROTO_UDP, "bad IPv4 protocol (want UDP)")
    udp = ip[ihl:total]
    qemu_gate.require(len(udp) >= 8, "short UDP reply")
    sport, dport, ulen, _ = struct.unpack_from("!HHHH", udp, 0)
    qemu_gate.require(8 <= ulen <= len(udp), "bad UDP length")
    return sport, dport, udp[8:ulen]


def percentile(values, pct):
    """Returns linear nearest-rank percentile (pct in 0..100) for non-empty values."""
    if not values:
        raise ValueError("percentile requires at least one sample")
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def summarize_phase(name, rtts_ms, paid_sent, total_sent, elapsed_sec):
    """Builds summary metrics dictionary for one benchmark phase."""
    paid_recv = len(rtts_ms)
    drop_rate = 0.0 if paid_sent == 0 else (paid_sent - paid_recv) / paid_sent
    pps = 0.0 if elapsed_sec <= 0 else paid_recv / elapsed_sec
    p50 = percentile(rtts_ms, 50) if rtts_ms else float("inf")
    p99 = percentile(rtts_ms, 99) if rtts_ms else float("inf")
    return {
        "name": name,
        "paid_sent": paid_sent,
        "paid_recv": paid_recv,
        "total_sent": total_sent,
        "drop_rate": drop_rate,
        "p50_ms": p50,
        "p99_ms": p99,
        "paid_pps": pps,
    }


def evaluate_priority_gate(baseline, protected, max_paid_drop_rate=0.0):
    """Checks Wave 3 QEMU priority benchmark exit criteria."""
    if protected["paid_sent"] <= 0:
        raise RuntimeError("protected phase sent no paid probes")
    if protected["drop_rate"] > max_paid_drop_rate:
        raise RuntimeError(
            f"paid drop rate {protected['drop_rate']:.3f} exceeds {max_paid_drop_rate:.3f}"
        )
    if protected["paid_recv"] != protected["paid_sent"]:
        raise RuntimeError("protected phase lost paid replies")
    if baseline["paid_recv"] > 0 and baseline["p99_ms"] > 0:
        # Protected p99 under classifier must beat or stay within baseline noise margin.
        limit_ms = max(baseline["p99_ms"] * 1.15, baseline["p99_ms"] + 5.0)
        if protected["p99_ms"] > limit_ms:
            raise RuntimeError(
                f"protected p99 {protected['p99_ms']:.2f} ms exceeded baseline bound {limit_ms:.2f} ms"
            )
    return True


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
                    time.sleep(0.01)
                raise RuntimeError(f"timeout during {description}")

            wait_for(
                lambda: bool(select.select([listener], [], [], 0)[0]), "network bind"
            )
            conn, _ = listener.accept()
            with conn:
                def read_exact(length):
                    data = b""
                    while len(data) < length:
                        wait_for(
                            lambda: bool(select.select([conn], [], [], 0)[0]),
                            "frame length or body",
                        )
                        part = conn.recv(length - len(data))
                        qemu_gate.require(bool(part), "QEMU network socket closed")
                        data += part
                    return data

                def recv_frame():
                    length = struct.unpack("!I", read_exact(4))[0]
                    qemu_gate.require(14 <= length <= 2048, "invalid frame length")
                    return read_exact(length)

                def tx_frame(frame):
                    conn.sendall(struct.pack("!I", len(frame)) + frame)

                wait_for(
                    lambda: b"NETKRAFT READY" in guest_path.read_bytes(),
                    "guest boot and bind",
                )

                tx_frame(qemu_gate.arp_request())
                qemu_gate.check_arp(recv_frame())

                def run_flood_phase(name, total_frames):
                    rtts_ms = []
                    paid_sent = 0
                    t_start = time.monotonic()
                    seq = 0
                    while seq < total_frames:
                        # Burst 19 flood packets followed by 1 paid probe (95% / 5% mix).
                        for _ in range(19):
                            if seq >= total_frames:
                                break
                            tx_frame(flood_udp_frame(seq, forged=(seq % 2 == 0)))
                            seq += 1
                        if seq >= total_frames:
                            break
                        probe_id = paid_sent
                        tx_t = time.monotonic()
                        tx_frame(paid_udp_echo_request(probe_id))
                        paid_sent += 1
                        seq += 1

                        # Collect matching paid reply; stop waiting only after short drain window.
                        probe_deadline = min(deadline, tx_t + 0.5)
                        got = False
                        while time.monotonic() < probe_deadline:
                            rem = max(0.001, probe_deadline - time.monotonic())
                            ready = select.select([conn], [], [], min(0.02, rem))[0]
                            if not ready:
                                continue
                            frame = recv_frame()
                            sport, dport, payload = parse_udp_echo_reply(frame)
                            if (
                                sport == qemu_gate.ECHO_PORT
                                and dport == PAID_SPORT
                                and len(payload) >= UDP_TOKEN_LEN + 8
                                and struct.unpack_from("!I", payload, UDP_TOKEN_LEN)[0] == probe_id
                            ):
                                rtts_ms.append((time.monotonic() - tx_t) * 1000.0)
                                got = True
                                break
                        if not got:
                            print(f"{name}: paid probe {probe_id} timed out", file=log, flush=True)

                    elapsed = time.monotonic() - t_start
                    summary = summarize_phase(name, rtts_ms, paid_sent, total_frames, elapsed)
                    print(f"PHASE {summary}", file=log, flush=True)
                    return summary

                baseline = run_flood_phase("baseline", args.rounds * 20)

                # Enable classifier on guest (loadLevel = 2) and await ACK.
                tx_frame(ddos_ctrl_packet(True, load_level=2))
                ack_deadline = min(deadline, time.monotonic() + 2.0)
                ctrl_ok = False
                while time.monotonic() < ack_deadline:
                    if select.select([conn], [], [], 0.02)[0]:
                        frame = recv_frame()
                        sport, dport, payload = parse_udp_echo_reply(frame)
                        if sport == DDOS_CTRL_PORT and dport == CTRL_SPORT and payload == b"OK":
                            ctrl_ok = True
                            break
                qemu_gate.require(ctrl_ok, "DDoS control enable ACK timeout")

                protected = run_flood_phase("protected", args.rounds * 20)
                evaluate_priority_gate(baseline, protected)
                print(
                    f"PASS: QEMU DDoS priority gate "
                    f"(baseline p99={baseline['p99_ms']:.2f}ms drop={baseline['drop_rate']:.2%}; "
                    f"protected p99={protected['p99_ms']:.2f}ms drop={protected['drop_rate']:.2%})",
                    file=log,
                    flush=True,
                )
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
    parser.add_argument("--rounds", type=int, default=10)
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
    print(f"PASS: QEMU DDoS priority gate; logs: {args.log_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
