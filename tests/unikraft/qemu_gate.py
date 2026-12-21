#!/usr/bin/env python3
"""Boot the guest and check raw Ethernet replies through a QEMU socket.

The host peer sends an ARP request, an ICMP Echo request, a UDP echo
datagram, and a TCP handshake with a data exchange and an orderly
close. The guest runs a UDP echo listener and a TCP echo listener on
port 7. The gate checks the Ethernet, IPv4, and transport fields, the
addresses, the echoed payload, and the IPv4, ICMP, UDP, and TCP
checksums.
"""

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
UDP_PAYLOAD = b"netkraft-udp-echo\x00\xff\x02"
TCP_PAYLOAD = b"netkraft-tcp-echo\x00\xff\x03"
ECHO_PORT = 7
UDP_HOST_PORT = 4242
TCP_HOST_PORT = 5353
IPPROTO_UDP = 17
IPPROTO_TCP = 6

# TCP flags (RFC 793).
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    value = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while value >> 16:
        value = (value & 0xFFFF) + (value >> 16)
    return (~value) & 0xFFFF


def transport_checksum(src_ip, dst_ip, proto, segment):
    """IPv4 pseudo-header checksum over one transport segment."""
    pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, proto, len(segment))
    return checksum(pseudo + segment)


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


def _ipv4(payload, proto, src_ip, dst_ip):
    total = 20 + len(payload)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total, 0x1234, 0, 64, proto, 0, src_ip, dst_ip
    )
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return ip + payload


def echo_request():
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x4251, 7) + PAYLOAD
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
    return GUEST_MAC + HOST_MAC + b"\x08\x00" + _ipv4(icmp, 1, HOST_IP, GUEST_IP)


def udp_echo_request():
    body = struct.pack("!HHHH", UDP_HOST_PORT, ECHO_PORT, 8 + len(UDP_PAYLOAD), 0)
    body += UDP_PAYLOAD
    csum = transport_checksum(HOST_IP, GUEST_IP, IPPROTO_UDP, body)
    if csum == 0:
        csum = 0xFFFF
    body = body[:6] + struct.pack("!H", csum) + body[8:]
    return (
        GUEST_MAC + HOST_MAC + b"\x08\x00" + _ipv4(body, IPPROTO_UDP, HOST_IP, GUEST_IP)
    )


def tcp_segment(seq, ack, flags, payload=b"", sport=TCP_HOST_PORT, dport=ECHO_PORT):
    """Host to guest TCP segment: base header, checksum, and payload."""
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    tcp += payload
    csum = transport_checksum(HOST_IP, GUEST_IP, IPPROTO_TCP, tcp)
    tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
    return (
        GUEST_MAC + HOST_MAC + b"\x08\x00" + _ipv4(tcp, IPPROTO_TCP, HOST_IP, GUEST_IP)
    )


def tcp_syn(seq):
    return tcp_segment(seq, 0, TCP_SYN)


def tcp_ack(seq, ack, payload=b""):
    return tcp_segment(seq, ack, TCP_ACK | TCP_PSH if payload else TCP_ACK, payload)


def tcp_fin(seq, ack):
    return tcp_segment(seq, ack, TCP_FIN | TCP_ACK)


def parse_ipv4(frame):
    """Split a reply frame into (ipv4_header, l4_bytes) after checks."""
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
    require(ip[12:16] == GUEST_IP and ip[16:20] == HOST_IP, "bad IPv4 addresses")
    require(struct.unpack_from("!H", ip, 6)[0] & 0x3FFF == 0, "fragmented IPv4 reply")
    return ip, ihl, total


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
    ip, ihl, total = parse_ipv4(frame)
    require(ip[9] == 1, "bad IPv4 protocol (want ICMP)")
    icmp = ip[ihl:total]
    require(checksum(icmp) == 0, "bad ICMP checksum")
    require(
        icmp[:2] == b"\x00\x00" and icmp[4:] == struct.pack("!HH", 0x4251, 7) + PAYLOAD,
        "bad ICMP echo reply",
    )


def check_udp_echo(frame):
    ip, ihl, total = parse_ipv4(frame)
    require(ip[9] == IPPROTO_UDP, "bad IPv4 protocol (want UDP)")
    udp = ip[ihl:total]
    require(len(udp) >= 8, "short UDP header")
    sport, dport, length, csum = struct.unpack_from("!HHHH", udp, 0)
    require(sport == ECHO_PORT, "bad UDP echo source port")
    require(dport == UDP_HOST_PORT, "bad UDP echo destination port")
    require(length == len(udp), "bad UDP length")
    require(
        transport_checksum(GUEST_IP, HOST_IP, IPPROTO_UDP, udp) == 0xFFFF
        or transport_checksum(GUEST_IP, HOST_IP, IPPROTO_UDP, udp) == 0,
        "bad UDP checksum",
    )
    require(udp[8 : total - ihl] == UDP_PAYLOAD, "bad UDP echo payload")


def parse_tcp(frame):
    """Validate a guest IPv4/TCP reply and return (flags, seq, ack, payload)."""
    ip, ihl, total = parse_ipv4(frame)
    require(ip[9] == IPPROTO_TCP, "bad IPv4 protocol (want TCP)")
    tcp = ip[ihl:total]
    require(len(tcp) >= 20, "short TCP header")
    sport, dport = struct.unpack_from("!HH", tcp, 0)
    require(sport == ECHO_PORT, "bad TCP source port")
    require(dport == TCP_HOST_PORT, "bad TCP destination port")
    seq, ack = struct.unpack_from("!II", tcp, 4)
    data_offset = (tcp[12] >> 4) * 4
    require(20 <= data_offset <= len(tcp), "bad TCP data offset")
    flags = tcp[13]
    require(
        transport_checksum(GUEST_IP, HOST_IP, IPPROTO_TCP, tcp) == 0,
        "bad TCP checksum",
    )
    return flags, seq, ack, tcp[data_offset:]


def check_tcp_synack(frame, our_seq):
    flags, seq, ack, _ = parse_tcp(frame)
    require((flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK), "not a SYN,ACK")
    require(ack == (our_seq + 1) & 0xFFFFFFFF, "bad SYN,ACK acknowledgement")
    require(not (flags & TCP_RST), "SYN,ACK carries RST")
    return seq


def check_tcp_echo(frame, payload, our_ack):
    flags, seq, ack, data = parse_tcp(frame)
    require(flags & TCP_ACK, "echo segment has no ACK")
    require(
        not (flags & (TCP_SYN | TCP_FIN | TCP_RST)), "echo segment has a control flag"
    )
    require(ack == our_ack, "bad echo acknowledgement")
    require(data == payload, "bad echo payload")


def check_tcp_fin(frame, our_ack):
    flags, seq, ack, _ = parse_tcp(frame)
    require((flags & (TCP_FIN | TCP_ACK)) == (TCP_FIN | TCP_ACK), "not a FIN,ACK")
    require(ack == our_ack, "bad FIN acknowledgement")


def run(args, log, guest_path):
    deadline = time.monotonic() + args.timeout
    with socket.socket() as listener, guest_path.open("wb") as guest:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        cmd = [
            args.qemu,
            "-machine",
            f"pc,accel={args.accel}",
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
        if args.smp > 1:
            cmd += ["-smp", str(args.smp)]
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

                def read_exact(length):
                    data = b""
                    while len(data) < length:
                        wait_for(
                            lambda: bool(select.select([conn], [], [], 0)[0]),
                            "frame length or body",
                        )
                        part = conn.recv(length - len(data))
                        require(bool(part), "QEMU network socket closed")
                        data += part
                    return data

                def recv_frame():
                    length = struct.unpack("!I", read_exact(4))[0]
                    require(14 <= length <= 2048, "invalid Ethernet frame length")
                    frame = read_exact(length)
                    print(f"RX: {frame.hex()}", file=log, flush=True)
                    return frame

                def tx(name, frame):
                    print(f"TX {name}: {frame.hex()}", file=log, flush=True)
                    conn.sendall(struct.pack("!I", len(frame)) + frame)

                def recv_reply(name, validate):
                    frame = recv_frame()
                    validate(frame)
                    print(f"PASS {name}", file=log, flush=True)
                    return frame

                def recv_until(name, accept):
                    """Read frames until one satisfies accept; skip interim ACKs."""
                    while True:
                        frame = recv_frame()
                        result = accept(frame)
                        if result is not None:
                            print(f"PASS {name}", file=log, flush=True)
                            return result

                wait_for(
                    lambda: b"NETKRAFT READY" in guest_path.read_bytes(),
                    "guest boot and bind",
                )

                # Synchronous one-frame replies: ARP, ICMP Echo, UDP echo.
                tx("ARP", arp_request())
                recv_reply("ARP", check_arp)
                tx("ICMP", echo_request())
                recv_reply("ICMP", check_echo)
                tx("UDP", udp_echo_request())
                recv_reply("UDP echo", check_udp_echo)

                # TCP handshake, data transfer, and orderly close.
                our_seq = 1000
                tx("TCP SYN", tcp_syn(our_seq))
                synack = recv_frame()
                guest_seq = check_tcp_synack(synack, our_seq)
                print("PASS TCP SYN,ACK", file=log, flush=True)
                guest_ack = (guest_seq + 1) & 0xFFFFFFFF
                our_seq = (our_seq + 1) & 0xFFFFFFFF
                tx("TCP ACK", tcp_ack(our_seq, guest_ack))

                # Data: the guest answers with a bare ACK then the echo.
                guest_data_ack = (our_seq + len(TCP_PAYLOAD)) & 0xFFFFFFFF
                tx("TCP data", tcp_ack(our_seq, guest_ack, TCP_PAYLOAD))
                our_seq = guest_data_ack

                def echo_seen(frame):
                    if parse_tcp(frame)[3] == TCP_PAYLOAD:
                        check_tcp_echo(frame, TCP_PAYLOAD, guest_data_ack)
                        return frame
                    return None

                recv_until("TCP echo", echo_seen)

                # Close: the guest acknowledges the FIN, then sends its own FIN.
                fin_ack = (our_seq + 1) & 0xFFFFFFFF
                tx("TCP FIN", tcp_fin(our_seq, guest_data_ack))

                def fin_seen(frame):
                    if (parse_tcp(frame)[0] & TCP_FIN) != 0:
                        check_tcp_fin(frame, fin_ack)
                        return frame
                    return None

                recv_until("TCP close", fin_seen)

                if args.smp > 1 or args.stress:
                    # Stage-3 exit gate [Ticket 4ccaf9abc8]: per-shard
                    # pumps pinned to their own lcpos must finish the
                    # two-shard posix stress without errors.
                    wait_for(
                        lambda: (
                            b"NETKRAFT SMP STRESS PASS" in guest_path.read_bytes()
                            or b"NETKRAFT SMP STRESS FAIL" in guest_path.read_bytes()
                        ),
                        "SMP stress completion",
                    )
                    require(
                        b"NETKRAFT SMP STRESS PASS" in guest_path.read_bytes(),
                        "SMP stress did not pass",
                    )
                    print("PASS SMP stress (per-shard pumps)", file=log, flush=True)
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
    parser.add_argument(
        "--accel",
        choices=["tcg", "kvm"],
        default="tcg",
        help="QEMU accelerator; kvm needs /dev/kvm access",
    )
    parser.add_argument(
        "--stress",
        action="store_true",
        help="also require the guest SMP stress to pass at any vCPU count",
    )
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument(
        "--smp",
        type=int,
        default=1,
        help="QEMU vCPU count; above 1 also requires the guest SMP stress to pass",
    )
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
        print("PASS: QEMU ARP, ICMP, UDP, and TCP gate", file=log)
    print(f"PASS: QEMU ARP, ICMP, UDP, and TCP gate; logs: {args.log_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
