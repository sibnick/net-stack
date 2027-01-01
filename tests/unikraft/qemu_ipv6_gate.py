#!/usr/bin/env python3
"""Boot the auto-runtime dual-stack IPv6 Unikraft guest and check raw
Ethernet IPv6 and IPv4 replies through a QEMU socket (ticket fc2ddde967).

Checks:
1. Proactive NDP NS emitted at boot for gateway fd00::2.
2. Peer NS for fd00::15 gets solicited NA (proves DAD completed).
3. ICMPv6 Echo Request/Reply.
4. UDPv6 echo with valid non-zero checksum.
5. TCPv6 handshake (MSS 1440), data echo, and orderly FIN close.
6. ICMPv6 Packet Too Big honors RFC 5927 quote validation:
   - PTB quoting UDP matches no connection: ignored, and the
     1348-byte UDPv6 datagram still echoes.
   - PTB quoting the unacked FIN of a live TCPv6 connection clamps
     PMTU to the 1280-byte floor.
   - 1280-byte UDPv6 echo (1232 B payload) succeeds.
   - 1348-byte UDPv6 datagram (1300 B payload) draws no reply.
   - 1060-byte TCPv6 echo (1000 B payload) succeeds and closes.
7. Concurrent IPv4 ARP, ICMPv4, UDPv4, and TCPv4 echo on the same guest.
"""

import argparse
import pathlib
import select
import socket
import struct
import subprocess
import sys
import time

import qemu_gate as v4

HOST_MAC = v4.HOST_MAC
GUEST_MAC = v4.GUEST_MAC
HOST_IP6 = socket.inet_pton(socket.AF_INET6, "fd00::2")
GUEST_IP6 = socket.inet_pton(socket.AF_INET6, "fd00::15")
HOST_IP4 = v4.HOST_IP
GUEST_IP4 = v4.GUEST_IP

ETH_P_IPV6 = 0x86DD
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_ICMPV6 = 58
ICMPV6_PACKET_TOO_BIG = 2
ICMPV6_ECHO_REQUEST = 128
ICMPV6_ECHO_REPLY = 129
ICMPV6_ND_NS = 135
ICMPV6_ND_NA = 136
NDP_OPT_SLLAO = 1
NDP_OPT_TLLAO = 2
NDP_FLAG_SOLICITED = 0x40
NDP_FLAG_OVERRIDE = 0x20

ECHO_PORT = 7
UDP6_HOST_PORT = 4242
TCP6_HOST_PORT = 5353
TCP6_PTB_PORT = 5354
TCP6_PTB2_PORT = 5355
TCP6_MSS = 1440

ICMP6_PAYLOAD = b"netkraft-qemu-v6-echo\x00\xff\x01"
UDP6_PAYLOAD = b"netkraft-udp6-echo\x00\xff\x02"
TCP6_PAYLOAD = b"netkraft-tcp6-echo\x00\xff\x03"

TCP_FIN = v4.TCP_FIN
TCP_SYN = v4.TCP_SYN
TCP_RST = v4.TCP_RST
TCP_PSH = v4.TCP_PSH
TCP_ACK = v4.TCP_ACK


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sol_node_ip6(addr):
    return b"\xff\x02" + b"\x00" * 9 + b"\x01\xff" + addr[13:16]


def mcast_mac6(addr):
    return b"\x33\x33" + addr[12:16]


def v6_checksum(src_ip6, dst_ip6, next_hdr, payload):
    """RFC 8200 pseudo-header checksum."""
    pseudo = struct.pack("!16s16sI3xB", src_ip6, dst_ip6, len(payload), next_hdr)
    return v4.checksum(pseudo + payload)


def _ipv6_frame(dst_mac, src_mac, src_ip6, dst_ip6, next_hdr, payload, hlim=64):
    ver_tc_fl = struct.pack("!I", 6 << 28)
    hdr = ver_tc_fl + struct.pack("!HBB", len(payload), next_hdr, hlim)
    hdr += src_ip6 + dst_ip6
    return dst_mac + src_mac + struct.pack("!H", ETH_P_IPV6) + hdr + payload


def ndp_ns_frame(src_mac, src_ip6, target_ip6, hlim=255):
    dst_ip6 = sol_node_ip6(target_ip6)
    dst_mac = mcast_mac6(dst_ip6)
    body = struct.pack(
        "!BBHI16sBB6s", ICMPV6_ND_NS, 0, 0, 0, target_ip6, NDP_OPT_SLLAO, 1, src_mac
    )
    csum = v6_checksum(src_ip6, dst_ip6, IPPROTO_ICMPV6, body)
    body = body[:2] + struct.pack("!H", csum) + body[4:]
    return _ipv6_frame(
        dst_mac, src_mac, src_ip6, dst_ip6, IPPROTO_ICMPV6, body, hlim=hlim
    )


def ndp_na_frame(
    src_mac,
    dst_mac,
    src_ip6,
    dst_ip6,
    target_ip6,
    solicited=True,
    override=True,
    hlim=255,
):
    flags = (NDP_FLAG_SOLICITED if solicited else 0) | (
        NDP_FLAG_OVERRIDE if override else 0
    )
    body = struct.pack(
        "!BBHBBBB16sBB6s",
        ICMPV6_ND_NA,
        0,
        0,
        flags,
        0,
        0,
        0,
        target_ip6,
        NDP_OPT_TLLAO,
        1,
        src_mac,
    )
    csum = v6_checksum(src_ip6, dst_ip6, IPPROTO_ICMPV6, body)
    body = body[:2] + struct.pack("!H", csum) + body[4:]
    return _ipv6_frame(
        dst_mac, src_mac, src_ip6, dst_ip6, IPPROTO_ICMPV6, body, hlim=hlim
    )


def icmpv6_echo_request(ident, seq, payload):
    body = struct.pack("!BBHHH", ICMPV6_ECHO_REQUEST, 0, 0, ident, seq) + payload
    csum = v6_checksum(HOST_IP6, GUEST_IP6, IPPROTO_ICMPV6, body)
    body = body[:2] + struct.pack("!H", csum) + body[4:]
    return _ipv6_frame(GUEST_MAC, HOST_MAC, HOST_IP6, GUEST_IP6, IPPROTO_ICMPV6, body)


def icmpv6_ptb_frame(mtu, quoted_ipv6):
    body = struct.pack("!BBHI", ICMPV6_PACKET_TOO_BIG, 0, 0, mtu) + quoted_ipv6
    csum = v6_checksum(HOST_IP6, GUEST_IP6, IPPROTO_ICMPV6, body)
    body = body[:2] + struct.pack("!H", csum) + body[4:]
    return _ipv6_frame(GUEST_MAC, HOST_MAC, HOST_IP6, GUEST_IP6, IPPROTO_ICMPV6, body)


def udp6_echo_request(payload, sport=UDP6_HOST_PORT, dport=ECHO_PORT):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    csum = v6_checksum(HOST_IP6, GUEST_IP6, IPPROTO_UDP, udp)
    if csum == 0:
        csum = 0xFFFF
    udp = udp[:6] + struct.pack("!H", csum) + udp[8:]
    return _ipv6_frame(GUEST_MAC, HOST_MAC, HOST_IP6, GUEST_IP6, IPPROTO_UDP, udp)


def tcp6_segment(seq, ack, flags, payload=b"", sport=TCP6_HOST_PORT, dport=ECHO_PORT):
    tcp = (
        struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
        + payload
    )
    csum = v6_checksum(HOST_IP6, GUEST_IP6, IPPROTO_TCP, tcp)
    tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
    return _ipv6_frame(GUEST_MAC, HOST_MAC, HOST_IP6, GUEST_IP6, IPPROTO_TCP, tcp)


def parse_ipv6(frame):
    """Parse Ethernet + fixed 40-byte IPv6 header."""
    require(len(frame) >= 54, "short IPv6 frame")
    require(struct.unpack_from("!H", frame, 12)[0] == ETH_P_IPV6, "not IPv6 ethertype")
    require(frame[6:12] == GUEST_MAC, "bad guest source MAC")
    ip = frame[14:]
    ver = ip[0] >> 4
    require(ver == 6, "bad IPv6 version")
    plen, nh, hlim = struct.unpack_from("!HBB", ip, 4)
    require(40 + plen <= len(ip), "truncated IPv6 payload")
    src6 = ip[8:24]
    dst6 = ip[24:40]
    return frame[:6], src6, dst6, nh, hlim, ip[40 : 40 + plen]


def is_proactive_ndp_ns(frame):
    """True if frame is a guest proactive NS for HOST_IP6 from GUEST_IP6."""
    if len(frame) < 54 or struct.unpack_from("!H", frame, 12)[0] != ETH_P_IPV6:
        return False
    dst_mac, src6, dst6, nh, hlim, body = parse_ipv6(frame)
    return (
        nh == IPPROTO_ICMPV6
        and len(body) >= 24
        and body[0] == ICMPV6_ND_NS
        and src6 == GUEST_IP6
        and body[8:24] == HOST_IP6
    )


def check_proactive_ndp_ns(frame):
    dst_mac, src6, dst6, nh, hlim, body = parse_ipv6(frame)
    want_dst = sol_node_ip6(HOST_IP6)
    require(dst_mac == mcast_mac6(want_dst), "bad NS destination MAC")
    require(src6 == GUEST_IP6, "bad NS source IPv6")
    require(dst6 == want_dst, "bad NS destination IPv6")
    require(nh == IPPROTO_ICMPV6, "bad NS next header")
    require(hlim == 255, "bad NS hop limit")
    require(len(body) >= 32, "short NS with SLLAO")
    require(body[0] == ICMPV6_ND_NS and body[1] == 0, "bad NS type/code")
    require(v6_checksum(src6, dst6, IPPROTO_ICMPV6, body) == 0, "bad NS checksum")
    require(body[8:24] == HOST_IP6, "bad NS target")
    require(
        body[24] == NDP_OPT_SLLAO and body[25] == 1 and body[26:32] == GUEST_MAC,
        "bad NS SLLAO",
    )


def check_ndp_na(frame, expected_target=GUEST_IP6):
    dst_mac, src6, dst6, nh, hlim, body = parse_ipv6(frame)
    require(dst_mac == HOST_MAC, "bad NA destination MAC")
    require(src6 == expected_target and dst6 == HOST_IP6, "bad NA addresses")
    require(nh == IPPROTO_ICMPV6, "bad NA next header")
    require(hlim == 255, "bad NA hop limit")
    require(len(body) >= 32, "short NA with TLLAO")
    require(body[0] == ICMPV6_ND_NA and body[1] == 0, "bad NA type/code")
    require(v6_checksum(src6, dst6, IPPROTO_ICMPV6, body) == 0, "bad NA checksum")
    flags = body[4]
    require(
        (flags & NDP_FLAG_SOLICITED) and (flags & NDP_FLAG_OVERRIDE),
        "NA missing S or O flag",
    )
    require(body[8:24] == expected_target, "bad NA target")
    require(
        body[24] == NDP_OPT_TLLAO and body[25] == 1 and body[26:32] == GUEST_MAC,
        "bad NA TLLAO",
    )


def check_icmpv6_echo_reply(frame, ident, seq, payload):
    dst_mac, src6, dst6, nh, hlim, body = parse_ipv6(frame)
    require(dst_mac == HOST_MAC, "bad echo destination MAC")
    require(src6 == GUEST_IP6 and dst6 == HOST_IP6, "bad echo IPv6 addresses")
    require(nh == IPPROTO_ICMPV6, "bad echo next header")
    require(len(body) >= 8, "short ICMPv6 echo reply")
    require(v6_checksum(src6, dst6, IPPROTO_ICMPV6, body) == 0, "bad ICMPv6 checksum")
    r_type, r_code, _, r_id, r_seq = struct.unpack_from("!BBHHH", body, 0)
    require(r_type == ICMPV6_ECHO_REPLY and r_code == 0, "not ICMPv6 Echo Reply")
    require(
        r_id == ident and r_seq == seq and body[8:] == payload,
        "bad ICMPv6 echo reply payload",
    )


def check_udp6_echo_reply(frame, payload, sport=UDP6_HOST_PORT):
    dst_mac, src6, dst6, nh, hlim, body = parse_ipv6(frame)
    require(dst_mac == HOST_MAC, "bad UDPv6 destination MAC")
    require(src6 == GUEST_IP6 and dst6 == HOST_IP6, "bad UDPv6 addresses")
    require(nh == IPPROTO_UDP, "bad UDPv6 next header")
    require(len(body) >= 8, "short UDPv6 header")
    r_sp, r_dp, r_len, r_csum = struct.unpack_from("!HHHH", body, 0)
    require(r_sp == ECHO_PORT and r_dp == sport, "bad UDPv6 ports")
    require(r_len == len(body), "bad UDPv6 length")
    require(r_csum != 0, "UDPv6 checksum must be non-zero (RFC 8200)")
    require(v6_checksum(src6, dst6, IPPROTO_UDP, body) == 0, "bad UDPv6 checksum")
    require(body[8:] == payload, "bad UDPv6 echo payload")


def parse_tcp6(frame, expected_dport=TCP6_HOST_PORT):
    dst_mac, src6, dst6, nh, hlim, tcp = parse_ipv6(frame)
    require(dst_mac == HOST_MAC, "bad TCPv6 destination MAC")
    require(src6 == GUEST_IP6 and dst6 == HOST_IP6, "bad TCPv6 addresses")
    require(nh == IPPROTO_TCP, "bad TCPv6 next header")
    require(len(tcp) >= 20, "short TCPv6 header")
    sport, dport = struct.unpack_from("!HH", tcp, 0)
    require(sport == ECHO_PORT and dport == expected_dport, "bad TCPv6 ports")
    seq, ack = struct.unpack_from("!II", tcp, 4)
    doff = (tcp[12] >> 4) * 4
    require(20 <= doff <= len(tcp), "bad TCPv6 data offset")
    flags = tcp[13]
    require(v6_checksum(src6, dst6, IPPROTO_TCP, tcp) == 0, "bad TCPv6 checksum")
    return flags, seq, ack, tcp[20:doff], tcp[doff:]


def _extract_mss(opts):
    i = 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(opts):
            break
        olen = opts[i + 1]
        if olen < 2 or i + olen > len(opts):
            break
        if kind == 2 and olen == 4:
            return struct.unpack_from("!H", opts, i + 2)[0]
        i += olen
    return None


def check_tcp6_synack(frame, our_seq, expected_dport=TCP6_HOST_PORT):
    flags, seq, ack, opts, _ = parse_tcp6(frame, expected_dport=expected_dport)
    require((flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK), "not a TCPv6 SYN,ACK")
    require(ack == (our_seq + 1) & 0xFFFFFFFF, "bad TCPv6 SYN,ACK acknowledgement")
    require(not (flags & TCP_RST), "TCPv6 SYN,ACK carries RST")
    mss = _extract_mss(opts)
    if mss is not None:
        require(mss == TCP6_MSS, f"bad TCPv6 MSS {mss}, want {TCP6_MSS}")
    return seq


def check_tcp6_echo(frame, payload, our_ack, expected_dport=TCP6_HOST_PORT):
    flags, seq, ack, _, data = parse_tcp6(frame, expected_dport=expected_dport)
    require(flags & TCP_ACK, "TCPv6 echo has no ACK")
    require(not (flags & (TCP_SYN | TCP_FIN | TCP_RST)), "TCPv6 echo has control flag")
    require(ack == our_ack, "bad TCPv6 echo acknowledgement")
    require(data == payload, "bad TCPv6 echo payload")


def check_tcp6_fin(frame, our_ack, expected_dport=TCP6_HOST_PORT):
    flags, seq, ack, _, _ = parse_tcp6(frame, expected_dport=expected_dport)
    require((flags & (TCP_FIN | TCP_ACK)) == (TCP_FIN | TCP_ACK), "not a TCPv6 FIN,ACK")
    require(ack == our_ack, "bad TCPv6 FIN acknowledgement")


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
        print("QEMU: " + " ".join(cmd), file=log, flush=True)
        proc = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=guest, stderr=subprocess.STDOUT
        )
        try:

            def wait_for(predicate, description, local_deadline=None):
                limit = (
                    deadline
                    if local_deadline is None
                    else min(deadline, local_deadline)
                )
                while time.monotonic() < limit:
                    if proc.poll() is not None:
                        raise RuntimeError(
                            f"QEMU exited during {description}: {proc.returncode}"
                        )
                    if b"NETKRAFT FAIL" in guest_path.read_bytes():
                        raise RuntimeError(f"guest failure during {description}")
                    if predicate():
                        return True
                    time.sleep(0.02)
                if local_deadline is not None:
                    return False
                raise RuntimeError(f"timeout during {description}")

            wait_for(
                lambda: bool(select.select([listener], [], [], 0)[0]), "network bind"
            )
            conn, _ = listener.accept()
            with conn:

                def read_exact(length, local_deadline=None):
                    data = b""
                    while len(data) < length:
                        ok = wait_for(
                            lambda: bool(select.select([conn], [], [], 0)[0]),
                            "frame length or body",
                            local_deadline=local_deadline,
                        )
                        if not ok:
                            return None
                        part = conn.recv(length - len(data))
                        require(bool(part), "QEMU network socket closed")
                        data += part
                    return data

                def recv_frame(local_deadline=None):
                    raw_len = read_exact(4, local_deadline=local_deadline)
                    if raw_len is None:
                        return None
                    length = struct.unpack("!I", raw_len)[0]
                    require(14 <= length <= 2048, "invalid Ethernet frame length")
                    frame = read_exact(length, local_deadline=local_deadline)
                    if frame is None:
                        return None
                    print(f"RX: {frame.hex()}", file=log, flush=True)
                    return frame

                def tx(name, frame):
                    print(f"TX {name}: {frame.hex()}", file=log, flush=True)
                    conn.sendall(struct.pack("!I", len(frame)) + frame)

                def maybe_answer_nud(frame):
                    if (
                        len(frame) >= 54
                        and struct.unpack_from("!H", frame, 12)[0] == ETH_P_IPV6
                    ):
                        _, src6, _, nh, _, body = parse_ipv6(frame)
                        if (
                            nh == IPPROTO_ICMPV6
                            and len(body) >= 24
                            and body[0] == ICMPV6_ND_NS
                            and body[8:24] == HOST_IP6
                        ):
                            tx(
                                "NDP NA (NUD)",
                                ndp_na_frame(
                                    HOST_MAC, GUEST_MAC, HOST_IP6, src6, HOST_IP6
                                ),
                            )
                            return True
                    return False

                def recv_until(name, accept, local_deadline=None):
                    while True:
                        frame = recv_frame(local_deadline=local_deadline)
                        if frame is None:
                            return None
                        result = accept(frame)
                        if result is not None:
                            print(f"PASS {name}", file=log, flush=True)
                            return result
                        maybe_answer_nud(frame)

                wait_for(
                    lambda: b"NETKRAFT READY" in guest_path.read_bytes(),
                    "guest boot and bind",
                )

                # 1. Proactive NDP NS emitted at boot for gateway fd00::2.
                def match_proactive_ns(frame):
                    if is_proactive_ndp_ns(frame):
                        check_proactive_ndp_ns(frame)
                        return frame
                    return None

                recv_until("proactive NDP NS", match_proactive_ns)
                tx(
                    "NDP NA",
                    ndp_na_frame(HOST_MAC, GUEST_MAC, HOST_IP6, GUEST_IP6, HOST_IP6),
                )

                # 2. Peer NS for fd00::15 gets solicited NA (proves DAD complete).
                tx("peer NDP NS", ndp_ns_frame(HOST_MAC, HOST_IP6, GUEST_IP6))

                def match_na(frame):
                    if (
                        len(frame) >= 54
                        and struct.unpack_from("!H", frame, 12)[0] == ETH_P_IPV6
                    ):
                        _, _, _, nh, _, body = parse_ipv6(frame)
                        if (
                            nh == IPPROTO_ICMPV6
                            and len(body) >= 24
                            and body[0] == ICMPV6_ND_NA
                        ):
                            check_ndp_na(frame, GUEST_IP6)
                            return frame
                    return None

                recv_until("DAD complete (solicited NA)", match_na)

                # 3. ICMPv6 Echo.
                tx("ICMPv6 Echo", icmpv6_echo_request(0x4261, 1, ICMP6_PAYLOAD))

                def match_icmp6_echo(frame):
                    if (
                        len(frame) >= 54
                        and struct.unpack_from("!H", frame, 12)[0] == ETH_P_IPV6
                    ):
                        _, _, _, nh, _, body = parse_ipv6(frame)
                        if (
                            nh == IPPROTO_ICMPV6
                            and len(body) >= 8
                            and body[0] == ICMPV6_ECHO_REPLY
                        ):
                            check_icmpv6_echo_reply(frame, 0x4261, 1, ICMP6_PAYLOAD)
                            return frame
                    return None

                recv_until("ICMPv6 Echo", match_icmp6_echo)

                # 4. UDPv6 echo.
                tx("UDPv6 echo", udp6_echo_request(UDP6_PAYLOAD))

                def match_udp6(payload, sport=UDP6_HOST_PORT):
                    def pred(frame):
                        if (
                            len(frame) >= 54
                            and struct.unpack_from("!H", frame, 12)[0] == ETH_P_IPV6
                        ):
                            _, _, _, nh, _, body = parse_ipv6(frame)
                            if nh == IPPROTO_UDP and len(body) >= 8:
                                r_dp = struct.unpack_from("!H", body, 2)[0]
                                if r_dp == sport:
                                    check_udp6_echo_reply(frame, payload, sport=sport)
                                    return frame
                        return None

                    return pred

                recv_until("UDPv6 echo", match_udp6(UDP6_PAYLOAD))

                # 5. TCPv6 handshake, data echo, and FIN close.
                our_seq = 2000
                tx("TCPv6 SYN", tcp6_segment(our_seq, 0, TCP_SYN))

                def match_synack6(frame):
                    if (
                        len(frame) >= 54
                        and struct.unpack_from("!H", frame, 12)[0] == ETH_P_IPV6
                    ):
                        _, _, _, nh, _, body = parse_ipv6(frame)
                        if nh == IPPROTO_TCP and len(body) >= 20:
                            r_dp = struct.unpack_from("!H", body, 2)[0]
                            if r_dp == TCP6_HOST_PORT:
                                return check_tcp6_synack(frame, our_seq)
                    return None

                guest_seq = recv_until("TCPv6 SYN,ACK (MSS 1440)", match_synack6)
                guest_ack = (guest_seq + 1) & 0xFFFFFFFF
                our_seq = (our_seq + 1) & 0xFFFFFFFF
                tx("TCPv6 ACK", tcp6_segment(our_seq, guest_ack, TCP_ACK))

                guest_data_ack = (our_seq + len(TCP6_PAYLOAD)) & 0xFFFFFFFF
                tx(
                    "TCPv6 data",
                    tcp6_segment(our_seq, guest_ack, TCP_ACK | TCP_PSH, TCP6_PAYLOAD),
                )
                our_seq = guest_data_ack

                def match_tcp6_echo(frame):
                    if (
                        len(frame) >= 54
                        and struct.unpack_from("!H", frame, 12)[0] == ETH_P_IPV6
                    ):
                        _, _, _, nh, _, body = parse_ipv6(frame)
                        if nh == IPPROTO_TCP and len(body) >= 20:
                            r_dp = struct.unpack_from("!H", body, 2)[0]
                            if r_dp == TCP6_HOST_PORT and parse_tcp6(frame)[4]:
                                check_tcp6_echo(frame, TCP6_PAYLOAD, guest_data_ack)
                                return frame
                    return None

                recv_until("TCPv6 echo", match_tcp6_echo)

                fin_ack = (our_seq + 1) & 0xFFFFFFFF
                tx(
                    "TCPv6 FIN",
                    tcp6_segment(our_seq, guest_data_ack, TCP_FIN | TCP_ACK),
                )

                def match_tcp6_fin(frame):
                    if (
                        len(frame) >= 54
                        and struct.unpack_from("!H", frame, 12)[0] == ETH_P_IPV6
                    ):
                        _, _, _, nh, _, body = parse_ipv6(frame)
                        if nh == IPPROTO_TCP and len(body) >= 20:
                            r_dp = struct.unpack_from("!H", body, 2)[0]
                            if r_dp == TCP6_HOST_PORT and (
                                parse_tcp6(frame)[0] & TCP_FIN
                            ):
                                check_tcp6_fin(frame, fin_ack)
                                return frame
                    return None

                recv_until("TCPv6 close", match_tcp6_fin)
                tx(
                    "TCPv6 final ACK",
                    tcp6_segment(
                        fin_ack,
                        (guest_seq + len(TCP6_PAYLOAD) + 2) & 0xFFFFFFFF,
                        TCP_ACK,
                    ),
                )

                # 6. ICMPv6 Packet Too Big honors RFC 5927 quote
                # validation. A PTB quoting UDP matches no connection,
                # so it must clamp nothing.
                quoted = _ipv6_frame(
                    HOST_MAC,
                    GUEST_MAC,
                    GUEST_IP6,
                    HOST_IP6,
                    IPPROTO_UDP,
                    struct.pack("!HHHH", ECHO_PORT, 40000, 72, 0) + b"q" * 64,
                )[14:]
                tx("ICMPv6 PTB mtu=576 quoting UDP", icmpv6_ptb_frame(576, quoted))
                time.sleep(0.1)

                big_udp6 = b"x" * 1300  # 40 + 8 + 1300 = 1348, fits 1500
                tx("UDPv6 1348B", udp6_echo_request(big_udp6, sport=UDP6_HOST_PORT + 2))
                got_big = recv_until(
                    "UDPv6 1348B echo after the ignored PTB",
                    match_udp6(big_udp6, sport=UDP6_HOST_PORT + 2),
                )
                require(
                    got_big is not None,
                    "a UDP-quote PTB clamped PMTU instead of being ignored",
                )
                print(
                    "PASS UDP-quote PTB ignored, 1348-byte UDPv6 echoed",
                    file=log,
                    flush=True,
                )

                # Open one TCPv6 connection and let the host close it.
                # The guest FIN stays unacked, so its sequence number
                # is an in-flight byte a PTB may quote (RFC 5927 4.1).
                q_seq = 5000
                tx(
                    "TCPv6 quote SYN",
                    tcp6_segment(q_seq, 0, TCP_SYN, sport=TCP6_PTB_PORT),
                )

                def match_quote_synack(frame):
                    if (
                        len(frame) >= 54
                        and struct.unpack_from("!H", frame, 12)[0] == ETH_P_IPV6
                    ):
                        _, _, _, nh, _, body = parse_ipv6(frame)
                        if nh == IPPROTO_TCP and len(body) >= 20:
                            r_dp = struct.unpack_from("!H", body, 2)[0]
                            if r_dp == TCP6_PTB_PORT:
                                return check_tcp6_synack(
                                    frame, q_seq, expected_dport=TCP6_PTB_PORT
                                )
                    return None

                q_gseq = recv_until("TCPv6 quote SYN,ACK", match_quote_synack)
                q_gack = (q_gseq + 1) & 0xFFFFFFFF
                q_seq = (q_seq + 1) & 0xFFFFFFFF
                tx(
                    "TCPv6 quote ACK",
                    tcp6_segment(q_seq, q_gack, TCP_ACK, sport=TCP6_PTB_PORT),
                )
                tx(
                    "TCPv6 host FIN",
                    tcp6_segment(q_seq, q_gack, TCP_FIN | TCP_ACK, sport=TCP6_PTB_PORT),
                )
                q_fin_ack = (q_seq + 1) & 0xFFFFFFFF
                q_gfin = (q_gseq + 1) & 0xFFFFFFFF

                def match_quote_fin(frame):
                    if (
                        len(frame) >= 54
                        and struct.unpack_from("!H", frame, 12)[0] == ETH_P_IPV6
                    ):
                        _, _, _, nh, _, body = parse_ipv6(frame)
                        if nh == IPPROTO_TCP and len(body) >= 20:
                            r_dp = struct.unpack_from("!H", body, 2)[0]
                            if r_dp == TCP6_PTB_PORT and (
                                parse_tcp6(frame, expected_dport=TCP6_PTB_PORT)[0]
                                & TCP_FIN
                            ):
                                check_tcp6_fin(
                                    frame, q_fin_ack, expected_dport=TCP6_PTB_PORT
                                )
                                return frame
                    return None

                recv_until("TCPv6 guest FIN", match_quote_fin)

                # Quote that unacked guest FIN with mtu=576. The quote
                # ties to the live connection, so PMTU clamps to the
                # RFC 8201 floor of 1280. Then ACK the FIN so the
                # guest stops its retransmit clock.
                fin_quote = _ipv6_frame(
                    HOST_MAC,
                    GUEST_MAC,
                    GUEST_IP6,
                    HOST_IP6,
                    IPPROTO_TCP,
                    struct.pack(
                        "!HHIIBBHHH",
                        ECHO_PORT,
                        TCP6_PTB_PORT,
                        q_gfin,
                        q_fin_ack,
                        0x50,
                        TCP_FIN | TCP_ACK,
                        16384,
                        0,
                        0,
                    ),
                )[14:]
                tx(
                    "ICMPv6 PTB mtu=576 quoting the FIN",
                    icmpv6_ptb_frame(576, fin_quote),
                )
                tx(
                    "TCPv6 FIN ACK",
                    tcp6_segment(
                        q_fin_ack,
                        (q_gfin + 1) & 0xFFFFFFFF,
                        TCP_ACK,
                        sport=TCP6_PTB_PORT,
                    ),
                )
                time.sleep(0.1)

                # The floor holds now: 1280 passes, 1348 is suppressed.
                ok_udp6 = b"m" * 1232  # 40 + 8 + 1232 = 1280
                tx("UDPv6 1280B", udp6_echo_request(ok_udp6, sport=UDP6_HOST_PORT + 1))
                recv_until(
                    "UDPv6 1280B echo (PTB floor)",
                    match_udp6(ok_udp6, sport=UDP6_HOST_PORT + 1),
                )

                blocked_udp6 = b"y" * 1300  # 40 + 8 + 1300 = 1348 > 1280
                tx(
                    "UDPv6 1348B",
                    udp6_echo_request(blocked_udp6, sport=UDP6_HOST_PORT + 2),
                )
                got_block = recv_until(
                    "unexpected UDPv6 1348B reply",
                    match_udp6(blocked_udp6, sport=UDP6_HOST_PORT + 2),
                    local_deadline=time.monotonic() + 0.6,
                )
                require(
                    got_block is None,
                    "guest echoed 1348-byte UDPv6 packet above clamped 1280 PMTU",
                )
                print(
                    "PASS UDPv6 1348B suppressed above 1280 PMTU", file=log, flush=True
                )

                # 1000-byte TCPv6 echo (40 + 20 + 1000 = 1060 <= 1280)
                # on a fresh port: the quote tuple may sit in TIME_WAIT.
                ptb_seq = 5100
                tx(
                    "TCPv6 PTB SYN",
                    tcp6_segment(ptb_seq, 0, TCP_SYN, sport=TCP6_PTB2_PORT),
                )

                def match_ptb_synack(frame):
                    if (
                        len(frame) >= 54
                        and struct.unpack_from("!H", frame, 12)[0] == ETH_P_IPV6
                    ):
                        _, _, _, nh, _, body = parse_ipv6(frame)
                        if nh == IPPROTO_TCP and len(body) >= 20:
                            r_dp = struct.unpack_from("!H", body, 2)[0]
                            if r_dp == TCP6_PTB2_PORT:
                                return check_tcp6_synack(
                                    frame, ptb_seq, expected_dport=TCP6_PTB2_PORT
                                )
                    return None

                ptb_gseq = recv_until("TCPv6 PTB SYN,ACK", match_ptb_synack)
                ptb_gack = (ptb_gseq + 1) & 0xFFFFFFFF
                ptb_seq = (ptb_seq + 1) & 0xFFFFFFFF
                tx(
                    "TCPv6 PTB ACK",
                    tcp6_segment(ptb_seq, ptb_gack, TCP_ACK, sport=TCP6_PTB2_PORT),
                )

                tcp_big = b"t" * 1000
                ptb_data_ack = (ptb_seq + len(tcp_big)) & 0xFFFFFFFF
                tx(
                    "TCPv6 1000B data",
                    tcp6_segment(
                        ptb_seq,
                        ptb_gack,
                        TCP_ACK | TCP_PSH,
                        tcp_big,
                        sport=TCP6_PTB2_PORT,
                    ),
                )
                ptb_seq = ptb_data_ack

                collected = bytearray()

                def match_tcp_big(frame):
                    if (
                        len(frame) >= 54
                        and struct.unpack_from("!H", frame, 12)[0] == ETH_P_IPV6
                    ):
                        _, _, _, nh, _, body = parse_ipv6(frame)
                        if nh == IPPROTO_TCP and len(body) >= 20:
                            r_dp = struct.unpack_from("!H", body, 2)[0]
                            if r_dp == TCP6_PTB2_PORT:
                                flags, _, ack, _, data = parse_tcp6(
                                    frame, expected_dport=TCP6_PTB2_PORT
                                )
                                if data:
                                    require(
                                        flags & TCP_ACK, "TCPv6 1000B echo missing ACK"
                                    )
                                    require(
                                        ack == ptb_data_ack, "TCPv6 1000B echo bad ack"
                                    )
                                    collected.extend(data)
                                    tx(
                                        "TCPv6 1000B ACK",
                                        tcp6_segment(
                                            ptb_seq,
                                            (ptb_gack + len(collected)) & 0xFFFFFFFF,
                                            TCP_ACK,
                                            sport=TCP6_PTB2_PORT,
                                        ),
                                    )
                                    if bytes(collected) == tcp_big:
                                        return frame
                    return None

                recv_until("TCPv6 1000B echo (above 576, within 1280)", match_tcp_big)
                ptb_fin_ack = (ptb_seq + 1) & 0xFFFFFFFF
                tx(
                    "TCPv6 PTB FIN",
                    tcp6_segment(
                        ptb_seq,
                        (ptb_gack + len(tcp_big)) & 0xFFFFFFFF,
                        TCP_FIN | TCP_ACK,
                        sport=TCP6_PTB2_PORT,
                    ),
                )

                def match_ptb_fin(frame):
                    if (
                        len(frame) >= 54
                        and struct.unpack_from("!H", frame, 12)[0] == ETH_P_IPV6
                    ):
                        _, _, _, nh, _, body = parse_ipv6(frame)
                        if nh == IPPROTO_TCP and len(body) >= 20:
                            r_dp = struct.unpack_from("!H", body, 2)[0]
                            if r_dp == TCP6_PTB2_PORT and (
                                parse_tcp6(frame, expected_dport=TCP6_PTB2_PORT)[0]
                                & TCP_FIN
                            ):
                                check_tcp6_fin(
                                    frame, ptb_fin_ack, expected_dport=TCP6_PTB2_PORT
                                )
                                return frame
                    return None

                recv_until("TCPv6 PTB close", match_ptb_fin)

                # 7. Concurrent IPv4 ARP, ICMPv4, UDPv4, and TCPv4 on the same dual-stack guest.
                tx("IPv4 ARP", v4.arp_request())

                def match_arp(frame):
                    if len(frame) >= 42 and frame[12:14] == b"\x08\x06":
                        v4.check_arp(frame)
                        return frame
                    return None

                recv_until("IPv4 ARP", match_arp)

                tx("IPv4 ICMP", v4.echo_request())

                def match_icmp4(frame):
                    if (
                        len(frame) >= 42
                        and frame[12:14] == b"\x08\x00"
                        and frame[23] == 1
                    ):
                        v4.check_echo(frame)
                        return frame
                    return None

                recv_until("IPv4 ICMP", match_icmp4)

                tx("IPv4 UDP", v4.udp_echo_request())

                def match_udp4(frame):
                    if (
                        len(frame) >= 42
                        and frame[12:14] == b"\x08\x00"
                        and frame[23] == IPPROTO_UDP
                    ):
                        v4.check_udp_echo(frame)
                        return frame
                    return None

                recv_until("IPv4 UDP echo", match_udp4)

                seq4 = 1000
                tx("IPv4 TCP SYN", v4.tcp_syn(seq4))

                def match_synack4(frame):
                    if (
                        len(frame) >= 54
                        and frame[12:14] == b"\x08\x00"
                        and frame[23] == IPPROTO_TCP
                    ):
                        return v4.check_tcp_synack(frame, seq4)
                    return None

                gseq4 = recv_until("IPv4 TCP SYN,ACK", match_synack4)
                gack4 = (gseq4 + 1) & 0xFFFFFFFF
                seq4 = (seq4 + 1) & 0xFFFFFFFF
                tx("IPv4 TCP ACK", v4.tcp_ack(seq4, gack4))

                dack4 = (seq4 + len(v4.TCP_PAYLOAD)) & 0xFFFFFFFF
                tx("IPv4 TCP data", v4.tcp_ack(seq4, gack4, v4.TCP_PAYLOAD))
                seq4 = dack4

                def match_tcp4_echo(frame):
                    if (
                        len(frame) >= 54
                        and frame[12:14] == b"\x08\x00"
                        and frame[23] == IPPROTO_TCP
                    ):
                        if v4.parse_tcp(frame)[3] == v4.TCP_PAYLOAD:
                            v4.check_tcp_echo(frame, v4.TCP_PAYLOAD, dack4)
                            return frame
                    return None

                recv_until("IPv4 TCP echo", match_tcp4_echo)

                fack4 = (seq4 + 1) & 0xFFFFFFFF
                tx("IPv4 TCP FIN", v4.tcp_fin(seq4, dack4))

                def match_tcp4_fin(frame):
                    if (
                        len(frame) >= 54
                        and frame[12:14] == b"\x08\x00"
                        and frame[23] == IPPROTO_TCP
                    ):
                        if v4.parse_tcp(frame)[0] & TCP_FIN:
                            v4.check_tcp_fin(frame, fack4)
                            return frame
                    return None

                recv_until("IPv4 TCP close", match_tcp4_fin)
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
    parser.add_argument("--accel", choices=["tcg", "kvm"], default="tcg")
    parser.add_argument("--timeout", type=float, default=45)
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
        print("PASS: QEMU dual-stack IPv6 gate", file=log)
    print(f"PASS: QEMU dual-stack IPv6 gate; logs: {args.log_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
