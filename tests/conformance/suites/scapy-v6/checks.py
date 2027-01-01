#!/usr/bin/env python3
"""IPv6 Scapy robustness checks for the live dual-stack NetKraft stack
(ticket f85098f086). One check per run:

    python3 checks.py <check-name> <artifact-dir>

Every probe asserts one outcome: silent discard, RST, challenge ACK,
ICMPv6 error, or the named reply. Each run writes its captured frames
to <artifact-dir>/<check-name>.pcap.
"""

import os
import socket
import struct
import sys
import threading
import time

from scapy.all import (
    Ether,
    ICMPv6DestUnreach,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptSrcLLAddr,
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6PacketTooBig,
    ICMPv6ParamProblem,
    IP,
    IPv6,
    IPv6ExtHdrFragment,
    IPv6ExtHdrRouting,
    Raw,
    TCP,
    UDP,
    conf,
    wrpcap,
)


def _env(name, default):
    value = os.environ.get(name, "").strip()
    return value or default


DEV = _env("NK_DEVICE", "nktap0")
STACK_IP = _env("NK_STACK_IP", "10.88.0.2")
STACK_IP6 = _env("NK_STACK_IP6", "fd00:88::2")
STACK_MAC = _env("NK_STACK_MAC", "02:00:00:00:00:02")
PEER_IP = _env("NK_PEER_IP", "10.88.0.1")
PEER_IP6 = _env("NK_PEER_IP6", "fd00:88::1")
ALL_NODES_IP6 = "ff02::1"
ALL_NODES_MAC = "33:33:00:00:00:01"
ECHO_PORT = 7
CLOSED_PORT = 81

SETTLE = 0.8
SILENCE = 1.6

conf.verb = 0


class CheckFail(Exception):
    pass


def sol_node_ip6(addr):
    """Solicited-node multicast address ff02::1:ffXX:XXXX."""
    raw = socket.inet_pton(socket.AF_INET6, addr)
    return socket.inet_ntop(
        socket.AF_INET6, b"\xff\x02" + b"\x00" * 9 + b"\x01\xff" + raw[13:16]
    )


def mc_mac6(addr):
    """IPv6 multicast Ethernet MAC 33:33:XX:XX:XX:XX."""
    raw = socket.inet_pton(socket.AF_INET6, addr)
    return "33:33:" + ":".join(f"{b:02x}" for b in raw[12:16])


def describe(frame):
    """Short one-line description for failure output."""
    if IPv6 in frame:
        ip6 = frame[IPv6]
        if TCP in frame:
            t = frame[TCP]
            return (
                f"TCP6 [{ip6.src}]:{t.sport}->[{ip6.dst}]:{t.dport} "
                f"flags={t.flags} seq={t.seq} ack={t.ack} len={len(t.payload)}"
            )
        if UDP in frame:
            u = frame[UDP]
            return f"UDP6 [{ip6.src}]:{u.sport}->[{ip6.dst}]:{u.dport} len={len(u.payload)}"
        if ICMPv6ParamProblem in frame:
            p = frame[ICMPv6ParamProblem]
            return f"ICMPv6 ParamProb code={p.code} ptr={p.ptr} {ip6.src}->{ip6.dst}"
        if ICMPv6DestUnreach in frame:
            d = frame[ICMPv6DestUnreach]
            return f"ICMPv6 DestUnreach code={d.code} {ip6.src}->{ip6.dst}"
        if ICMPv6EchoReply in frame:
            e = frame[ICMPv6EchoReply]
            return f"ICMPv6 EchoReply id={e.id} seq={e.seq} len={len(e.data)}"
        if ICMPv6ND_NA in frame:
            na = frame[ICMPv6ND_NA]
            return f"ICMPv6 NA tgt={na.tgt} S={na.S} O={na.O}"
        return f"IPv6 {ip6.src}->{ip6.dst} nh={ip6.nh}"
    if IP in frame:
        ip = frame[IP]
        if TCP in frame:
            t = frame[TCP]
            return (
                f"TCP4 {ip.src}:{t.sport}->{ip.dst}:{t.dport} "
                f"flags={t.flags} seq={t.seq} ack={t.ack} len={len(t.payload)}"
            )
        return f"IP4 {ip.src}->{ip.dst} proto={ip.proto}"
    return frame.summary()


class Net:
    """AF_PACKET sender and recorder with Scapy frame building."""

    def __init__(self):
        with open(f"/sys/class/net/{DEV}/address") as fh:
            self.my_mac = fh.read().strip()
        self.tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        self.tx.bind((DEV, 0))
        self.rx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        self.rx.bind((DEV, 0))
        self.rx.settimeout(0.5)
        self.captured = []
        self.alive = True
        self.thread = threading.Thread(target=self._record, daemon=True)
        self.thread.start()
        self.mark = 0

    def _record(self):
        while self.alive:
            try:
                data = self.rx.recvfrom(65536)[0]
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.captured.append(Ether(data))
            except Exception:  # noqa: BLE001
                pass

    def stop(self):
        self.alive = False
        for sock in (self.rx, self.tx):
            try:
                sock.close()
            except OSError:
                pass
        self.thread.join(timeout=2)

    def mark_now(self):
        self.mark = len(self.captured)

    def send_l2(self, l2):
        self.tx.send(bytes(l2))
        time.sleep(0.05)

    def send6(self, l4, dst_ip=STACK_IP6, dst_mac=STACK_MAC, src_ip=PEER_IP6, hlim=64):
        self.send_l2(
            Ether(dst=dst_mac, src=self.my_mac, type=0x86DD)
            / IPv6(src=src_ip, dst=dst_ip, hlim=hlim)
            / l4
        )

    def send4(self, l4, dst_ip=STACK_IP, dst_mac=STACK_MAC, src_ip=PEER_IP):
        self.send_l2(
            Ether(dst=dst_mac, src=self.my_mac, type=0x0800)
            / IP(src=src_ip, dst=dst_ip)
            / l4
        )

    def tcp(self, sport, dport, flags, seq, ack, payload=b"", **kw):
        t = TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, **kw)
        return t / Raw(load=payload) if payload else t

    def wait_all(self, wait=SETTLE):
        time.sleep(wait)
        return list(self.captured[self.mark :])

    def answers6(self, wait=SETTLE, include_ndp=False):
        out = []
        for f in self.wait_all(wait):
            if IPv6 not in f or f[IPv6].src != STACK_IP6:
                continue
            if not include_ndp and ICMPv6ND_NS in f:
                continue
            out.append(f)
        return out

    def answers4(self, wait=SETTLE):
        return [f for f in self.wait_all(wait) if IP in f and f[IP].src == STACK_IP]

    def expect_silence6(self, label, wait=SILENCE, include_ndp=False):
        got = self.answers6(wait, include_ndp=include_ndp)
        if got:
            raise CheckFail(
                f"{label}: want silence, got " + "; ".join(describe(f) for f in got)
            )

    def expect_one6(self, label, want, wait=SETTLE, include_ndp=False):
        got = self.answers6(wait, include_ndp=include_ndp)
        if len(got) != 1:
            raise CheckFail(
                f"{label}: want one IPv6 frame, got "
                + ("; ".join(describe(f) for f in got) or "none")
            )
        why = want(got[0])
        if why:
            raise CheckFail(f"{label}: {why} ({describe(got[0])})")
        return got[0]

    def expect_one4(self, label, want, wait=SETTLE):
        got = self.answers4(wait)
        if len(got) != 1:
            raise CheckFail(
                f"{label}: want one IPv4 frame, got "
                + ("; ".join(describe(f) for f in got) or "none")
            )
        why = want(got[0])
        if why:
            raise CheckFail(f"{label}: {why} ({describe(got[0])})")
        return got[0]


def prime_ndp(net):
    """Send a valid NS with SLLAO so NetKraft caches our MAC (RFC 4861)."""
    sn = sol_node_ip6(STACK_IP6)
    net.mark_now()
    ns = (
        Ether(dst=mc_mac6(sn), src=net.my_mac, type=0x86DD)
        / IPv6(src=PEER_IP6, dst=sn, hlim=255)
        / ICMPv6ND_NS(tgt=STACK_IP6)
        / ICMPv6NDOptSrcLLAddr(lladdr=net.my_mac)
    )
    net.send_l2(ns)

    def is_na(f):
        if ICMPv6ND_NA not in f:
            return "want Neighbor Advertisement"
        na = f[ICMPv6ND_NA]
        if na.tgt != STACK_IP6:
            return f"want target {STACK_IP6}, got {na.tgt}"
        if not na.S or not na.O:
            return f"want S=1 O=1, got S={na.S} O={na.O}"
        if f[IPv6].hlim != 255:
            return f"want hlim=255, got {f[IPv6].hlim}"
        if ICMPv6NDOptDstLLAddr not in f or f[ICMPv6NDOptDstLLAddr].lladdr != STACK_MAC:
            return "missing or wrong TLLAO"
        return None

    return net.expect_one6("prime NDP NS->NA", is_na, include_ndp=True)


def want_rst6(probe):
    def check(f):
        t = f[TCP] if TCP in f else None
        if t is None or "R" not in str(t.flags):
            return "want RST"
        if t.sport != probe["dport"] or t.dport != probe["sport"]:
            return "RST not on the probe four-tuple"
        if f[IPv6].dst != PEER_IP6:
            return "RST not addressed to the peer"
        return None

    return check


def want_ack6(ack):
    def check(f):
        t = f[TCP] if TCP in f else None
        if t is None or str(t.flags) != "A" or len(t.payload) != 0:
            return "want a bare ACK"
        if t.ack != ack:
            return f"want ack={ack}"
        return None

    return check


def want_param_prob(code, ptr):
    def check(f):
        if ICMPv6ParamProblem not in f:
            return "want ICMPv6 Parameter Problem"
        p = f[ICMPv6ParamProblem]
        if p.code != code or p.ptr != ptr:
            return f"want code={code} ptr={ptr}, got code={p.code} ptr={p.ptr}"
        return None

    return check


def handshake6(net, sport, dport=ECHO_PORT, base=1000):
    net.mark_now()
    net.send6(net.tcp(sport, dport, "S", base, 0))
    syn = net.expect_one6(
        f"IPv6 handshake sport {sport}",
        lambda f: (
            None
            if (TCP in f and "S" in str(f[TCP].flags) and "A" in str(f[TCP].flags))
            else "want SYN,ACK"
        ),
    )
    iss = syn[TCP].seq
    net.mark_now()
    net.send6(net.tcp(sport, dport, "A", base + 1, iss + 1))
    net.expect_silence6("final ACK6", wait=SETTLE)
    time.sleep(0.15)
    return iss, base + 1


def handshake4(net, sport, dport=ECHO_PORT, base=2000):
    net.mark_now()
    net.send4(net.tcp(sport, dport, "S", base, 0))
    syn = net.expect_one4(
        f"IPv4 handshake sport {sport}",
        lambda f: (
            None
            if (TCP in f and "S" in str(f[TCP].flags) and "A" in str(f[TCP].flags))
            else "want SYN,ACK"
        ),
    )
    iss = syn[TCP].seq
    net.mark_now()
    net.send4(net.tcp(sport, dport, "A", base + 1, iss + 1))
    got = net.answers4(SETTLE)
    if got:
        raise CheckFail(
            "final ACK4: want silence, got " + "; ".join(describe(f) for f in got)
        )
    time.sleep(0.15)
    return iss, base + 1


def echoed6(net, wait=SETTLE):
    out = b""
    for f in net.answers6(wait):
        if TCP in f:
            out += bytes(f[TCP].payload)
    return out


def echoed4(net, wait=SETTLE):
    out = b""
    for f in net.answers4(wait):
        if TCP in f:
            out += bytes(f[TCP].payload)
    return out


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def csum16(b):
    """One's complement of the one's complement 16-bit sum (RFC 1071)."""
    total = 0
    for k in range(0, len(b) - 1, 2):
        total += (b[k] << 8) | b[k + 1]
    if len(b) % 2:
        total += b[-1] << 8
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def icmpv6_redirect(target_ip6, quoted=b""):
    """ICMPv6 Redirect (type 137) crafted as bytes. This scapy build
    exports no class for Redirect, so the check writes the message and
    its checksum itself. Raw under IPv6 would set next header 59, so
    send_redirect states next header 58 explicitly."""
    msg = struct.pack("!BBHI", 137, 1, 0, 0)
    msg += socket.inet_pton(socket.AF_INET6, target_ip6)
    msg += quoted
    pseudo = (
        socket.inet_pton(socket.AF_INET6, PEER_IP6)
        + socket.inet_pton(socket.AF_INET6, STACK_IP6)
        + len(msg).to_bytes(4, "big")
        + bytes([0, 0, 0, 58])
    )
    ck = csum16(pseudo + msg) or 0xFFFF
    msg = msg[:2] + struct.pack("!H", ck) + msg[4:]
    return msg


def send_redirect(net, target_ip6, quoted=b""):
    msg = icmpv6_redirect(target_ip6, quoted)
    net.send_l2(
        Ether(dst=STACK_MAC, src=net.my_mac, type=0x86DD)
        / IPv6(src=PEER_IP6, dst=STACK_IP6, hlim=64, nh=58)
        / Raw(load=msg)
    )


def check_ndp_ns_na(net):
    """RFC 4861: NS with SLLAO draws a solicited NA with TLLAO."""
    prime_ndp(net)


def check_ndp_bad_hlim_drop(net):
    """RFC 4861 7.1: NDP messages with Hop Limit != 255 or Code != 0 drop."""
    sn = sol_node_ip6(STACK_IP6)
    net.mark_now()
    net.send_l2(
        Ether(dst=mc_mac6(sn), src=net.my_mac, type=0x86DD)
        / IPv6(src=PEER_IP6, dst=sn, hlim=64)
        / ICMPv6ND_NS(tgt=STACK_IP6)
        / ICMPv6NDOptSrcLLAddr(lladdr=net.my_mac)
    )
    net.expect_silence6("NS with hlim=64", include_ndp=True)

    net.mark_now()
    net.send_l2(
        Ether(dst=mc_mac6(sn), src=net.my_mac, type=0x86DD)
        / IPv6(src=PEER_IP6, dst=sn, hlim=255)
        / ICMPv6ND_NS(code=1, tgt=STACK_IP6)
        / ICMPv6NDOptSrcLLAddr(lladdr=net.my_mac)
    )
    net.expect_silence6("NS with code=1", include_ndp=True)

    net.mark_now()
    net.send_l2(
        Ether(dst=STACK_MAC, src=net.my_mac, type=0x86DD)
        / IPv6(src=PEER_IP6, dst=STACK_IP6, hlim=64)
        / ICMPv6ND_NA(tgt=PEER_IP6, S=1, O=1)
        / ICMPv6NDOptDstLLAddr(lladdr=net.my_mac)
    )
    net.expect_silence6("NA with hlim=64", include_ndp=True)

    # Confirm the stack still answers a valid NS.
    prime_ndp(net)


def check_icmpv6_echo(net):
    """RFC 4443: ICMPv6 Echo Request draws a matching Echo Reply."""
    prime_ndp(net)
    payload = b"netkraft-v6-echo"
    net.mark_now()
    net.send6(ICMPv6EchoRequest(id=0x1234, seq=7, data=payload))

    def is_reply(f):
        if ICMPv6EchoReply not in f:
            return "want ICMPv6 EchoReply"
        r = f[ICMPv6EchoReply]
        if r.id != 0x1234 or r.seq != 7 or bytes(r.data) != payload:
            return f"mismatch id={r.id} seq={r.seq} data={bytes(r.data)!r}"
        return None

    net.expect_one6("ICMPv6 Echo", is_reply)


def check_icmpv6_ptb_floor(net):
    """RFC 8201: Packet Too Big below 1280 clamps PMTU to 1280.

    RFC 5927 section 4.1: a PTB may only lower PMTU when its quote
    ties to a live TCP connection with the sequence in flight. A UDP
    quote matches no connection, so the first PTB must be dropped."""
    prime_ndp(net)
    quoted = (
        IPv6(src=STACK_IP6, dst=PEER_IP6)
        / UDP(sport=ECHO_PORT, dport=40000)
        / Raw(b"q" * 64)
    )
    net.mark_now()
    net.send6(ICMPv6PacketTooBig(mtu=576) / quoted)
    net.expect_silence6("PTB mtu=576 quoting UDP", wait=SETTLE)

    # Tie the next quote to a live connection. The client sends FIN.
    # The stack answers with its own FIN on sequence iss + 1. That
    # byte stays unacked, so the send window holds iss + 1 in flight
    # (RFC 5927 section 4.1). Wait for the stack FIN, then quote it.
    # The echo check below proves the PMTU actually dropped.
    iss, irs = handshake6(net, 50024)
    net.send6(net.tcp(50024, ECHO_PORT, "FA", irs, iss + 1))
    stack_fin = False
    for _ in range(10):
        time.sleep(0.3)
        for f in net.captured:
            if (
                IPv6 in f
                and TCP in f
                and f[IPv6].src == STACK_IP6
                and f[TCP].dport == 50024
                and "F" in str(f[TCP].flags)
            ):
                stack_fin = True
                break
        if stack_fin:
            break
    if not stack_fin:
        raise CheckFail("stack never sent FIN on the quote connection")
    tcp_quote = IPv6(src=STACK_IP6, dst=PEER_IP6) / TCP(
        sport=ECHO_PORT, dport=50024, flags="F", seq=iss + 1
    )
    net.send6(ICMPv6PacketTooBig(mtu=576) / tcp_quote)
    # PMTU is lowered. Ack the stack FIN so it stops retransmitting.
    net.send6(net.tcp(50024, ECHO_PORT, "A", irs + 1, iss + 2))

    # 1000-byte TCPv6 echo (40 IPv6 + 20 TCP + 1000 = 1060 bytes):
    # strictly larger than the reported 576 MTU and below the 1280 floor.
    # Proves PMTU was clamped up to the RFC 8201 1280-byte floor.
    iss, irs = handshake6(net, 50025)
    ok_payload = b"a" * 1000
    net.mark_now()
    net.send6(net.tcp(50025, ECHO_PORT, "PA", irs, iss + 1, ok_payload))
    if echoed6(net) != ok_payload:
        raise CheckFail(
            "1060-byte TCPv6 echo after PTB 576 did not return full payload"
        )
    net.send6(
        net.tcp(50025, ECHO_PORT, "A", irs + len(ok_payload), iss + 1 + len(ok_payload))
    )

    # 1300-byte TCPv6 echo (40 IPv6 + 20 TCP + 1300 = 1360 bytes > 1280):
    # exceeds the clamped 1280-byte PMTU so sendPacket rejects the segment.
    big_payload = b"b" * 1300
    net.mark_now()
    net.send6(
        net.tcp(
            50025,
            ECHO_PORT,
            "PA",
            irs + len(ok_payload),
            iss + 1 + len(ok_payload),
            big_payload,
        )
    )
    got_big = echoed6(net)
    if len(got_big) == len(big_payload):
        # Verify no single emitted IPv6 packet exceeded 1280 bytes.
        oversized = [
            f[IPv6].plen
            for f in net.captured[net.mark :]
            if IPv6 in f
            and f[IPv6].src == STACK_IP6
            and TCP in f
            and (40 + f[IPv6].plen) > 1280
        ]
        if oversized:
            raise CheckFail(
                f"TCPv6 reply exceeded 1280 PMTU floor: IPv6 sizes {[40 + x for x in oversized]}"
            )


def check_ext_rh0_policy(net):
    """RFC 5095: RH0 with segleft>0 returns ParamProb 4/0 ptr 42.
    RH0 with segleft==0 is ignored and advances."""
    prime_ndp(net)
    net.mark_now()
    rh0_bad = IPv6ExtHdrRouting(type=0, segleft=1, addresses=[PEER_IP6])
    net.send6(rh0_bad / ICMPv6EchoRequest(id=0x22, seq=1, data=b"rh0"))
    net.expect_one6("RH0 segleft=1", want_param_prob(0, 42))

    net.mark_now()
    rh0_ok = IPv6ExtHdrRouting(type=0, segleft=0, addresses=[PEER_IP6])
    net.send6(rh0_ok / ICMPv6EchoRequest(id=0x22, seq=2, data=b"ok"))
    net.expect_one6(
        "RH0 segleft=0",
        lambda f: (
            None
            if (ICMPv6EchoReply in f and f[ICMPv6EchoReply].seq == 2)
            else "want EchoReply seq=2"
        ),
    )


def check_ext_unknown_opt_actions(net):
    """RFC 8200 4.2 unknown option actions 00, 01, 10, 11."""
    prime_ndp(net)

    def send_dstopts(opt_type, seq, data, dst_ip=STACK_IP6, dst_mac=STACK_MAC):
        # Compute ICMPv6 checksum for exact dst_ip before wrapping raw DestOpts.
        icmp_built = bytes(
            IPv6(src=PEER_IP6, dst=dst_ip) / ICMPv6EchoRequest(id=1, seq=seq, data=data)
        )[40:]
        # 8-byte Destination Options header: [nh=58][len=0][opt_type][opt_len=2][0][0][PadN(0)]
        ext = bytes([58, 0, opt_type, 2, 0, 0, 1, 0])
        pkt = (
            Ether(dst=dst_mac, src=net.my_mac, type=0x86DD)
            / IPv6(
                src=PEER_IP6,
                dst=dst_ip,
                nh=60,
                plen=len(ext) + len(icmp_built),
                hlim=64,
            )
            / Raw(ext + icmp_built)
        )
        net.send_l2(pkt)

    # 00 (0x05): skip option and process echo.
    net.mark_now()
    send_dstopts(0x05, 1, b"skip")
    net.expect_one6(
        "opt 0x05 skip",
        lambda f: (
            None
            if (ICMPv6EchoReply in f and f[ICMPv6EchoReply].seq == 1)
            else "want EchoReply"
        ),
    )

    # 01 (0x45): silently discard.
    net.mark_now()
    send_dstopts(0x45, 2, b"drop")
    net.expect_silence6("opt 0x45 discard")

    # 10 (0x85) unicast: ParamProb code 2 at offset 42 (40 + 2).
    net.mark_now()
    send_dstopts(0x85, 3, b"pp2u")
    net.expect_one6("opt 0x85 unicast", want_param_prob(2, 42))

    # 11 (0xC5) unicast: ParamProb code 2 at offset 42.
    net.mark_now()
    send_dstopts(0xC5, 4, b"pp2cu")
    net.expect_one6("opt 0xC5 unicast", want_param_prob(2, 42))

    # 10 (0x85) multicast: ParamProb code 2 is still sent (RFC 4443 2.4(e.3)).
    net.mark_now()
    send_dstopts(0x85, 5, b"pp2m", dst_ip=ALL_NODES_IP6, dst_mac=ALL_NODES_MAC)
    net.expect_one6("opt 0x85 multicast", want_param_prob(2, 42))

    # 11 (0xC5) multicast: discard silently.
    net.mark_now()
    send_dstopts(0xC5, 6, b"dropm", dst_ip=ALL_NODES_IP6, dst_mac=ALL_NODES_MAC)
    net.expect_silence6("opt 0xC5 multicast")


def check_bad_checksums_v6(net):
    """Invalid ICMPv6, TCPv6, UDPv6, and zero UDPv6 checksums drop."""
    prime_ndp(net)
    net.mark_now()
    net.send6(ICMPv6EchoRequest(id=9, seq=1, cksum=0xBEEF, data=b"bad"))
    net.expect_silence6("ICMPv6 bad checksum")

    iss, irs = handshake6(net, 50061)
    net.mark_now()
    net.send6(net.tcp(50061, ECHO_PORT, "PA", irs, iss + 1, b"x", chksum=0xBEEF))
    net.expect_silence6("TCPv6 bad checksum")
    net.mark_now()
    net.send6(net.tcp(50061, ECHO_PORT, "PA", irs, iss + 1, b"x"))
    if echoed6(net) != b"x":
        raise CheckFail("TCPv6 connection failed after bad checksum segment")
    net.send6(net.tcp(50061, ECHO_PORT, "A", irs + 1, iss + 2))

    # UDPv6: bad checksum drops. Zero checksum also drops (RFC 8200 8.1).
    net.mark_now()
    net.send6(UDP(sport=5353, dport=ECHO_PORT, chksum=0xF00D) / Raw(b"u1"))
    net.expect_silence6("UDPv6 bad checksum")
    net.mark_now()
    net.send6(UDP(sport=5353, dport=ECHO_PORT, chksum=0) / Raw(b"u2"))
    net.expect_silence6("UDPv6 zero checksum")

    net.mark_now()
    net.send6(UDP(sport=5353, dport=ECHO_PORT) / Raw(b"ok"))
    got = [
        bytes(f[UDP].payload)
        for f in net.answers6()
        if UDP in f and f[UDP].dport == 5353
    ]
    if got != [b"ok"]:
        raise CheckFail(f"UDPv6 valid checksum did not echo: {got}")


def check_rst_rfc5961_v6(net):
    """RFC 5961 3.2 RST handling over IPv6."""
    prime_ndp(net)
    # Off-window RST -> silent drop.
    iss, irs = handshake6(net, 50030)
    net.mark_now()
    net.send6(net.tcp(50030, ECHO_PORT, "RA", irs + 100000, iss + 1))
    net.expect_silence6("off-window RST6")
    net.mark_now()
    net.send6(net.tcp(50030, ECHO_PORT, "PA", irs, iss + 1, b"a"))
    if echoed6(net) != b"a":
        raise CheckFail("off-window RST6 disturbed connection")
    net.send6(net.tcp(50030, ECHO_PORT, "A", irs + 1, iss + 2))

    # In-window off-edge RST -> challenge ACK, connection stays alive.
    net.mark_now()
    net.send6(net.tcp(50030, ECHO_PORT, "RA", irs + 11, iss + 2))
    net.expect_one6("off-edge RST6", want_ack6(irs + 1))
    net.mark_now()
    net.send6(net.tcp(50030, ECHO_PORT, "PA", irs + 1, iss + 2, b"b"))
    if echoed6(net) != b"b":
        raise CheckFail("off-edge RST6 disturbed connection")
    net.send6(net.tcp(50030, ECHO_PORT, "A", irs + 2, iss + 3))

    # On-edge RST -> resets connection.
    net.mark_now()
    net.send6(net.tcp(50030, ECHO_PORT, "RA", irs + 2, iss + 3))
    net.expect_silence6("on-edge RST6")
    net.mark_now()
    net.send6(net.tcp(50030, ECHO_PORT, "PA", irs + 2, iss + 3, b"z"))
    if echoed6(net, wait=SILENCE) != b"":
        raise CheckFail("connection survived on-edge RST6")


def check_closed_port_v6(net):
    """Closed TCPv6 port returns RST. Closed UDPv6 port returns ICMPv6 1/4."""
    prime_ndp(net)
    probe = {"sport": 50040, "dport": CLOSED_PORT}
    net.mark_now()
    net.send6(net.tcp(50040, CLOSED_PORT, "S", 1000, 0))
    net.expect_one6("SYN6 to closed port", want_rst6(probe))

    probe = {"sport": 50041, "dport": CLOSED_PORT}
    net.mark_now()
    net.send6(net.tcp(50041, CLOSED_PORT, "A", 7, 7))
    net.expect_one6("ACK6 to closed port", want_rst6(probe))

    net.mark_now()
    net.send6(UDP(sport=40010, dport=CLOSED_PORT) / Raw(b"closed"))

    def is_port_unreach(f):
        if ICMPv6DestUnreach not in f:
            return "want ICMPv6 DestUnreach"
        if f[ICMPv6DestUnreach].code != 4:
            return f"want code=4, got {f[ICMPv6DestUnreach].code}"
        return None

    net.expect_one6("UDP6 to closed port", is_port_unreach)


def check_listen_rst_stray_ack_v6(net):
    """RFC 9293 3.10.7.2 (ticket 7b37cd9e5b): a stray SYN,ACK at a
    live IPv6 listener answers a bare RST whose seq is the input ack."""
    prime_ndp(net)
    probe = {"sport": 50180, "dport": ECHO_PORT}
    net.mark_now()
    net.send6(net.tcp(50180, ECHO_PORT, "SA", 1000, 2000))

    def want_rst_seq(f):
        why = want_rst6(probe)(f)
        if why:
            return why
        if str(f[TCP].flags) != "R":
            return f"want bare RST, got flags={f[TCP].flags}"
        if f[TCP].seq != 2000:
            return f"want seq=2000 (the input ack), got seq={f[TCP].seq}"
        if f[TCP].ack != 0:
            return f"want ack=0, got ack={f[TCP].ack}"
        return None

    net.expect_one6("stray SYN,ACK6 to the listener", want_rst_seq)
    # The listener is still live: a normal handshake completes.
    handshake6(net, 50181)


def check_listen_rst_flag_mix_v6(net):
    """Ticket 81d20a4f14: FIN-only, no-flag, and ACK+FIN inputs at a
    live IPv6 listener answer the same reset fields the non-cookie
    listener rule and the closed-port rule answer. RFC 9293 3.10.7.2
    step 2 demands <SEQ=SEG.ACK><CTL=RST> for ACK-bearing inputs.
    SYN+FIN drops in silence before the socket lookup (ticket
    ae42848824). Cookie load is not reachable here: the tapnet runner
    attaches no PolicyState, so the cookie arm is pinned at unit level
    instead (tests/netkraft/ipv6_conformance.d)."""
    prime_ndp(net)

    def want_rst_ack(probe, ack):
        def check(f):
            why = want_rst6(probe)(f)
            if why:
                return why
            if "A" not in str(f[TCP].flags):
                return f"want RST,ACK, got flags={f[TCP].flags}"
            if f[TCP].seq != 0:
                return f"want seq=0, got seq={f[TCP].seq}"
            if f[TCP].ack != ack:
                return f"want ack={ack}, got ack={f[TCP].ack}"
            return None

        return check

    # FIN-only occupies one octet: the answer acknowledges SEG.SEQ+1.
    probe = {"sport": 50182, "dport": ECHO_PORT}
    net.mark_now()
    net.send6(net.tcp(50182, ECHO_PORT, "F", 7000, 0))
    net.expect_one6("FIN-only6 to the listener", want_rst_ack(probe, 7001))

    # A no-flag segment occupies no sequence space: ack is SEG.SEQ.
    probe = {"sport": 50183, "dport": ECHO_PORT}
    net.mark_now()
    net.send6(net.tcp(50183, ECHO_PORT, "", 7100, 0))
    net.expect_one6("no-flags segment6 to the listener", want_rst_ack(probe, 7100))

    # ACK+FIN is ACK-bearing: <SEQ=SEG.ACK><CTL=RST>, no ACK flag.
    probe = {"sport": 50184, "dport": ECHO_PORT}
    net.mark_now()
    net.send6(net.tcp(50184, ECHO_PORT, "FA", 7200, 7333))

    def want_bare_rst(f):
        why = want_rst6(probe)(f)
        if why:
            return why
        if str(f[TCP].flags) != "R":
            return f"want bare RST, got flags={f[TCP].flags}"
        if f[TCP].seq != 7333:
            return f"want seq=7333 (the input ack), got seq={f[TCP].seq}"
        if f[TCP].ack != 0:
            return f"want ack=0, got ack={f[TCP].ack}"
        return None

    net.expect_one6("ACK+FIN6 to the listener", want_bare_rst)

    # SYN+FIN dies before the socket lookup: silence.
    net.mark_now()
    net.send6(net.tcp(50185, ECHO_PORT, "SF", 7300, 0))
    net.expect_silence6("SYN+FIN6 to the listener")

    # The listener is still live: a normal handshake completes.
    handshake6(net, 50186)


def check_flag_edges_v6(net):
    """Multicast SYN, SYN+FIN, SYN+RST, bare ACK, and reserved bits over IPv6."""
    prime_ndp(net)
    net.mark_now()
    net.send6(
        net.tcp(50050, ECHO_PORT, "S", 1000, 0),
        dst_ip=ALL_NODES_IP6,
        dst_mac=ALL_NODES_MAC,
    )
    net.expect_silence6("multicast SYN6 to ff02::1")

    net.mark_now()
    net.send6(net.tcp(50090, ECHO_PORT, "SF", 1000, 0))
    net.expect_silence6("SYN+FIN6 to listener")

    net.mark_now()
    net.send6(net.tcp(50091, ECHO_PORT, "SR", 1000, 0))
    net.expect_silence6("SYN+RST6 to listener")

    probe = {"sport": 50092, "dport": ECHO_PORT}
    net.mark_now()
    net.send6(net.tcp(50092, ECHO_PORT, "A", 7, 7))
    net.expect_one6("bare ACK6 to listener", want_rst6(probe))

    iss, irs = handshake6(net, 50094)
    net.mark_now()
    net.send6(net.tcp(50094, ECHO_PORT, "SF", irs, iss + 1))
    net.expect_silence6("SYN+FIN6 to established")

    net.mark_now()
    net.send6(net.tcp(50094, ECHO_PORT, 0x40 | 0x10 | 0x08, irs, iss + 1, b"r6"))
    if echoed6(net) != b"r6":
        raise CheckFail("reserved-bit data segment over IPv6 was not accepted")


def check_dual_stack_isolation(net):
    """Concurrent IPv4 and IPv6 echo sessions do not cross-talk."""
    prime_ndp(net)
    iss4, irs4 = handshake4(net, 51004)
    iss6, irs6 = handshake6(net, 51006)

    net.mark_now()
    net.send4(net.tcp(51004, ECHO_PORT, "PA", irs4, iss4 + 1, b"from-v4"))
    if echoed4(net) != b"from-v4":
        raise CheckFail("IPv4 echo failed in dual-stack session")
    net.send4(net.tcp(51004, ECHO_PORT, "A", irs4 + 7, iss4 + 8))

    net.mark_now()
    net.send6(net.tcp(51006, ECHO_PORT, "PA", irs6, iss6 + 1, b"from-v6"))
    if echoed6(net) != b"from-v6":
        raise CheckFail("IPv6 echo failed in dual-stack session")
    net.send6(net.tcp(51006, ECHO_PORT, "A", irs6 + 7, iss6 + 8))

    # Bad IPv4 segment must not affect the IPv6 connection.
    net.mark_now()
    net.send4(
        net.tcp(51004, ECHO_PORT, "PA", irs4 + 7, iss4 + 8, b"bad", chksum=0xBEEF)
    )
    net.expect_silence6("bad IPv4 must not trigger IPv6", wait=SETTLE)

    net.mark_now()
    net.send6(net.tcp(51006, ECHO_PORT, "PA", irs6 + 7, iss6 + 8, b"still-v6"))
    if echoed6(net) != b"still-v6":
        raise CheckFail("IPv6 session broke after bad IPv4 segment")
    net.send6(net.tcp(51006, ECHO_PORT, "A", irs6 + 15, iss6 + 16))


def check_frag_policy_pin(net):
    """IPv6 Fragment Headers drop silently: first fragment, atomic
    header, non-first fragment, and a nested duplicate all draw no
    reply. The listener stays alive afterwards."""
    prime_ndp(net)

    def fh_case(label, nh, offset, mflag, upper):
        # send6 prepends the IPv6 header, so pass the Fragment Header
        # chain only. A full IPv6 packet here would double-encapsulate.
        net.mark_now()
        net.send6(IPv6ExtHdrFragment(nh=nh, offset=offset, m=mflag, id=0x5EED) / upper)
        net.expect_silence6(label)

    fh_case(
        "first-fragment SYN",
        6,
        0,
        1,
        TCP(sport=50200, dport=ECHO_PORT, flags="S", seq=1000),
    )
    fh_case("atomic fragment header with echo", 58, 0, 0, ICMPv6EchoRequest(id=5))
    fh_case("non-first fragment", 6, 100, 0, Raw(load=b"tail-bytes!!"))
    # A Fragment Header behind another Fragment Header is a duplicate
    # shape and drops as well.
    net.mark_now()
    net.send6(
        IPv6ExtHdrFragment(nh=44, offset=0, m=1, id=0x5EED)
        / IPv6ExtHdrFragment(nh=58, offset=0, m=0, id=0x5EED)
        / ICMPv6EchoRequest(id=6)
    )
    net.expect_silence6("nested duplicate Fragment Header")
    # Service intact: a clean handshake and echo still work.
    iss, irs = handshake6(net, 50201)
    net.send6(net.tcp(50201, ECHO_PORT, "PA", irs, iss + 1, b"alive"))
    if echoed6(net) != b"alive":
        raise CheckFail("listener broke after Fragment Header probes")


def check_icmp_redirect_ignore(net):
    """ICMPv6 Redirect (type 137) is inert: no reply and no path
    change to the echo service."""
    prime_ndp(net)
    iss, irs = handshake6(net, 50210)
    net.send6(net.tcp(50210, ECHO_PORT, "PA", irs, iss + 1, b"before"))
    if echoed6(net) != b"before":
        raise CheckFail("baseline echo failed")
    # Ack the echo: an unacked reply retransmits into the probe windows.
    net.send6(net.tcp(50210, ECHO_PORT, "A", irs + 6, iss + 7))
    irs += 6
    quoted = bytes(
        IPv6(src=STACK_IP6, dst=PEER_IP6)
        / TCP(sport=ECHO_PORT, dport=50210, flags="A", seq=iss + 1)
    )
    for target in (PEER_IP6, STACK_IP6):
        net.mark_now()
        send_redirect(net, target, quoted)
        net.expect_silence6(f"ICMPv6 Redirect target {target}")
    # Off-path target as well.
    net.mark_now()
    send_redirect(net, "2001:db8::1")
    net.expect_silence6("off-path ICMPv6 Redirect")
    # The echo path did not change.
    net.send6(net.tcp(50210, ECHO_PORT, "PA", irs, iss + 1, b"after"))
    if echoed6(net) != b"after":
        raise CheckFail("echo broke after ICMPv6 Redirects")


def check_echo_reply_flood(net):
    """ICMPv6 Echo traffic must not amplify: at most one reply per
    request, and Echo Replies reflect nothing."""
    prime_ndp(net)
    reqs = 120
    net.mark_now()
    for i in range(reqs):
        net.send6(ICMPv6EchoRequest(id=i, seq=0))
    outs = net.answers6(wait=SILENCE + 1.0)
    reps = [f for f in outs if ICMPv6EchoReply in f]
    if len(reps) > reqs:
        raise CheckFail(f"amplification: {len(reps)} replies to {reqs} requests")
    # Echo Replies must not reflect anything back.
    net.mark_now()
    for i in range(40):
        net.send6(ICMPv6EchoReply(id=i, seq=0))
    net.expect_silence6("flood of ICMPv6 Echo Replies", wait=SILENCE)


CHECKS = {
    "ndp_ns_na": check_ndp_ns_na,
    "ndp_bad_hlim_drop": check_ndp_bad_hlim_drop,
    "icmpv6_echo": check_icmpv6_echo,
    "icmpv6_ptb_floor": check_icmpv6_ptb_floor,
    "ext_rh0_policy": check_ext_rh0_policy,
    "ext_unknown_opt_actions": check_ext_unknown_opt_actions,
    "bad_checksums_v6": check_bad_checksums_v6,
    "rst_rfc5961_v6": check_rst_rfc5961_v6,
    "closed_port_v6": check_closed_port_v6,
    "listen_rst_stray_ack_v6": check_listen_rst_stray_ack_v6,
    "listen_rst_flag_mix_v6": check_listen_rst_flag_mix_v6,
    "flag_edges_v6": check_flag_edges_v6,
    "dual_stack_isolation": check_dual_stack_isolation,
    "frag_policy_pin": check_frag_policy_pin,
    "icmp_redirect_ignore": check_icmp_redirect_ignore,
    "echo_reply_flood": check_echo_reply_flood,
}


def main(argv):
    if len(argv) != 3 or argv[1] not in CHECKS:
        print(f"usage: checks.py <{'|'.join(sorted(CHECKS))}> <artifact-dir>")
        return 2
    name, outdir = argv[1], argv[2]
    net = Net()
    try:
        CHECKS[name](net)
    except CheckFail as why:
        reason = str(why)
    except Exception as why:  # noqa: BLE001
        reason = f"unexpected {type(why).__name__}: {why}"
    else:
        reason = ""
    finally:
        net.stop()
        wrpcap(f"{outdir}/{name}.pcap", net.captured)
    if reason:
        print(f"FAIL scapy-v6/{name}: {reason}")
        return 1
    print(f"PASS scapy-v6/{name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
