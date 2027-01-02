#!/usr/bin/env python3
"""Scapy robustness checks for the live NetKraft stack (ticket
1b632cfb7c). One check per run:

    python3 checks.py <check-name> <artifact-dir>

Every probe asserts exactly one outcome: silent discard, RST,
challenge ACK, or the named normal reply. A wrong outcome fails the
check. The full frame exchange lands in
<artifact-dir>/<check-name>.pcap for defect triage.

Run inside the Phase 7 harness container, started by run.sh. The
stack side is one fresh stack per check: the tapnet runner at
10.88.0.2, or the unikernel guest booted by qemu/run-tap.sh at
10.0.2.15. Scapy peers over AF_PACKET on the peer tap. The container
kernel holds no address on the device, so no kernel socket or kernel
RST joins the exchange (see the run.sh topology note).

Addressing comes from the environment (NK_DEVICE, NK_STACK_IP,
NK_STACK_MAC, NK_PEER_IP, NK_BCAST_IP, NK_PROBE_IP, NK_FLOOD_SYNACKS) so
the same checks run against the host runner and the QEMU guest. With no
environment set, the constants below are the host harness values.

Capture and inject use two plain AF_PACKET sockets. The scapy
AsyncSniffer proved unreliable on the tap devices this harness
creates and destroys per check: its capture thread died right after
start in some runs, while a raw bound socket (the tcpdump path) saw
every frame. One socket sends, the other records, so the kernel
always delivers its transmit clone to the recorder.
"""

import os
import socket
import struct
import sys
import threading
import time

from scapy.all import ARP, ICMP, Ether, IP, Raw, TCP, UDP, conf, wrpcap


def _env(name, default):
    """One addressing constant, overridable from the environment."""
    value = os.environ.get(name, "").strip()
    return value or default


DEV = _env("NK_DEVICE", "nktap0")
STACK_IP = _env("NK_STACK_IP", "10.88.0.2")
STACK_MAC = _env("NK_STACK_MAC", "02:00:00:00:00:02")  # the runner --mac default
PEER_IP = _env("NK_PEER_IP", "10.88.0.1")
BCAST_IP = _env("NK_BCAST_IP", "10.88.0.255")  # directed broadcast, /24
# Unused source address for the ARP liveness probe: the peer subnet, .99.
PROBE_IP = _env("NK_PROBE_IP", PEER_IP.rsplit(".", 1)[0] + ".99")
# Half-open bound for check_syn_flood: the free slots of the eight-slot
# TCP table (POSIX_MAX_TCP_SOCKETS). A listener reports a half-open child
# as soon as its SYN,ACK is out, so the accept loop drains the queue and
# the free slots bind first. The host runner holds three slots (TCP echo,
# HTTP, and the survivor), so five remain. The unikernel guest holds two
# (TCP echo and the survivor), so six remain.
FLOOD_SYNACKS = int(_env("NK_FLOOD_SYNACKS", "5"))
MC_IP = "224.0.0.5"
MC_MAC = "01:00:5e:00:00:05"
ECHO_PORT = 7
CLOSED_PORT = 81

SETTLE = 0.8  # window to catch one reply
SILENCE = 1.6  # window that must stay empty

conf.verb = 0


class CheckFail(Exception):
    pass


def describe(frame):
    """One short line for a failure message."""
    if IP not in frame:
        return frame.summary()
    ip = frame[IP]
    if TCP in frame:
        t = frame[TCP]
        return (
            f"TCP {ip.src}:{t.sport}->{ip.dst}:{t.dport} "
            f"flags={t.flags} seq={t.seq} ack={t.ack} len={len(t.payload)}"
        )
    if UDP in frame:
        u = frame[UDP]
        return f"UDP {ip.src}:{u.sport}->{ip.dst}:{u.dport} len={len(u.payload)}"
    return f"IP {ip.src}->{ip.dst} proto={ip.proto}"


class Net:
    """AF_PACKET sender plus recorder, with scapy frame building."""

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
            except Exception:  # noqa: BLE001 - noise must not kill capture
                pass

    def stop(self):
        self.alive = False
        for sock in (self.rx, self.tx):
            try:
                sock.close()
            except OSError:
                pass
        self.thread.join(timeout=2)

    def frames(self):
        return list(self.captured)

    def mark_now(self):
        self.mark = len(self.captured)

    def send(self, l4, dst_ip=STACK_IP, dst_mac=STACK_MAC, src_ip=PEER_IP):
        self.send_l2(
            Ether(dst=dst_mac, src=self.my_mac, type=0x800)
            / IP(src=src_ip, dst=dst_ip)
            / l4
        )

    def send_l2(self, l2):
        self.tx.send(bytes(l2))
        time.sleep(0.05)

    def tcp(self, sport, dport, flags, seq, ack, payload=b"", **kw):
        t = TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, **kw)
        return t / Raw(load=payload) if payload else t

    def wait_all(self, wait=SETTLE):
        """All frames seen since the last mark_now()."""
        time.sleep(wait)
        return list(self.captured[self.mark :])

    def answers(self, wait=SETTLE):
        """Stack IP frames seen since the last mark_now()."""
        return [f for f in self.wait_all(wait) if IP in f and f[IP].src == STACK_IP]

    def expect_silence(self, label, wait=SILENCE):
        got = self.answers(wait)
        if got:
            raise CheckFail(
                f"{label}: want silence, got " + "; ".join(describe(f) for f in got)
            )

    def expect_one(self, label, want, wait=SETTLE):
        got = self.answers(wait)
        if len(got) != 1:
            raise CheckFail(
                f"{label}: want exactly one frame, got "
                + ("; ".join(describe(f) for f in got) or "none")
            )
        why = want(got[0])
        if why:
            raise CheckFail(f"{label}: {why} ({describe(got[0])})")
        return got[0]


def want_rst_of(probe):
    def check(f):
        t = f[TCP] if TCP in f else None
        if t is None or "R" not in str(t.flags):
            return "want RST"
        if t.sport != probe["dport"] or t.dport != probe["sport"]:
            return "RST not on the probe four-tuple"
        if f[IP].dst != PEER_IP:
            return "RST not addressed to the peer"
        return None

    return check


def want_ack(ack):
    def check(f):
        t = f[TCP] if TCP in f else None
        if t is None or str(t.flags) != "A" or len(t.payload) != 0:
            return "want a bare ACK"
        if t.ack != ack:
            return f"want ack={ack}"
        return None

    return check


def tsopt(tsval):
    """One RFC 7323 timestamp option with a zero echo reply. This
    scapy build names option kind 8 "Timestamp" (capital T); an
    unknown name is silently skipped, so keep the case exact."""
    return [("Timestamp", (tsval, 0))]


def handshake(net, sport, dport=ECHO_PORT, base=1000):
    """Three-way handshake as the peer. Returns (iss, irs) where iss is
    the stack's initial sequence number and irs is our next send seq."""
    net.mark_now()
    net.send(net.tcp(sport, dport, "S", base, 0))
    syn = net.expect_one(
        f"handshake from sport {sport}",
        lambda f: (
            None
            if ("S" in str(f[TCP].flags) and "A" in str(f[TCP].flags))
            else "want SYN,ACK"
        ),
    )
    iss = syn[TCP].seq
    net.mark_now()
    net.send(net.tcp(sport, dport, "A", base + 1, iss + 1))
    net.expect_silence("final ACK", wait=SETTLE)
    time.sleep(0.15)  # give the service one loop to accept the child
    return iss, base + 1


def send_data(net, sport, seq, payload, dport=ECHO_PORT):
    net.mark_now()
    net.send(net.tcp(sport, dport, "PA", seq, 0, payload))


def echoed(net, wait=SETTLE):
    out = b""
    for f in net.answers(wait):
        if TCP in f:
            out += bytes(f[TCP].payload)
    return out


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


def frag_needed(mtu, inner_bytes):
    """ICMP Dest Unreach Frag Needed crafted as bytes. This scapy
    build has no named mtu field on ICMP, so the check writes the
    next-hop MTU field and the checksum itself."""
    msg = struct.pack("!BBHHH", 3, 4, 0, 0, mtu) + inner_bytes
    ck = csum16(msg) or 0xFFFF
    msg = msg[:2] + struct.pack("!H", ck) + msg[4:]
    return Raw(load=msg)


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def check_baseline_echo(net):
    """Gate sanity: handshake plus echo round trip."""
    iss, irs = handshake(net, 50001)
    send_data(net, 50001, irs, b"netkraft")
    if echoed(net) != b"netkraft":
        raise CheckFail("baseline echo did not return the payload")


def check_rst_offedge_challenge(net):
    """RFC 5961 3.2: an in-window RST off the edge gets a challenge ACK
    and no state change."""
    iss, irs = handshake(net, 50010)
    net.mark_now()
    net.send(net.tcp(50010, ECHO_PORT, "RA", irs + 10, iss + 1))
    net.expect_one("in-window off-edge RST", want_ack(irs))
    send_data(net, 50010, irs, b"alive")
    if echoed(net) != b"alive":
        raise CheckFail("connection state changed after challenge ACK")


def check_rst_edge_reset(net):
    """RFC 5961 3.2: a RST at the exact next expected octet resets."""
    iss, irs = handshake(net, 50020)
    send_data(net, 50020, irs, b"d")
    if echoed(net) != b"d":
        raise CheckFail("baseline data was not echoed")
    net.mark_now()
    net.send(net.tcp(50020, ECHO_PORT, "RA", irs + 1, iss + 1))
    net.expect_silence("edge RST")
    send_data(net, 50020, irs + 1, b"z")
    if echoed(net, wait=SILENCE) != b"":
        raise CheckFail("connection survived an on-edge RST")


def check_rst_offwindow_silent(net):
    """RFC 5961 3.2: an off-window RST drops silently."""
    iss, irs = handshake(net, 50030)
    net.mark_now()
    net.send(net.tcp(50030, ECHO_PORT, "RA", irs + 100000, iss + 1))
    net.expect_silence("off-window RST")
    send_data(net, 50030, irs, b"alive")
    if echoed(net) != b"alive":
        raise CheckFail("off-window RST changed the connection")


def check_closed_port_rst(net):
    """A probe to a closed port answers on the exact four-tuple."""
    probe = {"sport": 50040, "dport": CLOSED_PORT}
    net.mark_now()
    net.send(net.tcp(50040, CLOSED_PORT, "S", 1000, 0))
    net.expect_one("SYN to closed port", want_rst_of(probe))
    probe = {"sport": 50041, "dport": CLOSED_PORT}
    net.mark_now()
    net.send(net.tcp(50041, CLOSED_PORT, "A", 7, 7))
    net.expect_one("ACK to closed port", want_rst_of(probe))


def check_listen_rst_stray_ack(net):
    """RFC 9293 3.10.7.2 (ticket 7b37cd9e5b): a stray SYN,ACK at a
    live listener answers a bare RST whose seq is the input ack."""
    probe = {"sport": 50180, "dport": ECHO_PORT}
    net.mark_now()
    net.send(net.tcp(50180, ECHO_PORT, "SA", 1000, 2000))

    def want_rst_seq(f):
        why = want_rst_of(probe)(f)
        if why:
            return why
        if str(f[TCP].flags) != "R":
            return f"want bare RST, got flags={f[TCP].flags}"
        if f[TCP].seq != 2000:
            return f"want seq=2000 (the input ack), got seq={f[TCP].seq}"
        if f[TCP].ack != 0:
            return f"want ack=0, got ack={f[TCP].ack}"
        return None

    net.expect_one("stray SYN,ACK to the listener", want_rst_seq)
    # The listener is still live: a normal handshake completes.
    handshake(net, 50181)


def check_listen_rst_flag_mix(net):
    """Ticket 81d20a4f14: FIN-only, no-flag, and ACK+FIN inputs at a
    live listener answer the same reset fields the non-cookie listener
    rule and the closed-port rule answer. RFC 9293 3.10.7.2 step 2
    demands <SEQ=SEG.ACK><CTL=RST> for ACK-bearing inputs. SYN+FIN
    drops in silence before the socket lookup (ticket ae42848824).
    Cookie load is not reachable here: the tapnet runner attaches no
    PolicyState, so the cookie arm is pinned at unit level instead
    (tests/netkraft/posix_shims.d, tests/netkraft/ipv6_conformance.d)."""

    def want_rst_ack(probe, ack):
        def check(f):
            why = want_rst_of(probe)(f)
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
    net.send(net.tcp(50182, ECHO_PORT, "F", 7000, 0))
    net.expect_one("FIN-only to the listener", want_rst_ack(probe, 7001))

    # A no-flag segment occupies no sequence space: ack is SEG.SEQ.
    probe = {"sport": 50183, "dport": ECHO_PORT}
    net.mark_now()
    net.send(net.tcp(50183, ECHO_PORT, "", 7100, 0))
    net.expect_one("no-flags segment to the listener", want_rst_ack(probe, 7100))

    # ACK+FIN is ACK-bearing: <SEQ=SEG.ACK><CTL=RST>, no ACK flag.
    probe = {"sport": 50184, "dport": ECHO_PORT}
    net.mark_now()
    net.send(net.tcp(50184, ECHO_PORT, "FA", 7200, 7333))

    def want_bare_rst(f):
        why = want_rst_of(probe)(f)
        if why:
            return why
        if str(f[TCP].flags) != "R":
            return f"want bare RST, got flags={f[TCP].flags}"
        if f[TCP].seq != 7333:
            return f"want seq=7333 (the input ack), got seq={f[TCP].seq}"
        if f[TCP].ack != 0:
            return f"want ack=0, got ack={f[TCP].ack}"
        return None

    net.expect_one("ACK+FIN to the listener", want_bare_rst)

    # SYN+FIN dies before the socket lookup: silence.
    net.mark_now()
    net.send(net.tcp(50185, ECHO_PORT, "SF", 7300, 0))
    net.expect_silence("SYN+FIN to the listener")

    # The listener is still live: a normal handshake completes.
    handshake(net, 50186)


def check_broadcast_no_answer(net):
    """Broadcast and multicast probes never pull an answer out."""
    net.mark_now()
    net.send(
        net.tcp(50050, ECHO_PORT, "S", 1000, 0),
        dst_ip=BCAST_IP,
        dst_mac="ff:ff:ff:ff:ff:ff",
    )
    net.expect_silence("broadcast SYN to the listener")
    net.mark_now()
    net.send(
        net.tcp(50051, CLOSED_PORT, "S", 1000, 0),
        dst_ip=BCAST_IP,
        dst_mac="ff:ff:ff:ff:ff:ff",
    )
    net.expect_silence("broadcast SYN to a closed port")
    net.mark_now()
    net.send(
        net.tcp(50052, ECHO_PORT, "A", 7, 7),
        dst_ip=BCAST_IP,
        dst_mac="ff:ff:ff:ff:ff:ff",
    )
    net.expect_silence("broadcast ACK to a closed port")
    net.mark_now()
    net.send(net.tcp(50053, ECHO_PORT, "S", 1000, 0), dst_ip=MC_IP, dst_mac=MC_MAC)
    net.expect_silence("multicast SYN to the listener")
    # Unicast must still be answered, so the silence above is a policy
    # choice, not a dead listener.
    handshake(net, 50054)


def check_bad_checksums(net):
    """Invalid TCP, UDP, and IPv4 checksums drop silently."""
    # Bad IPv4 header checksum on a SYN: no SYN,ACK.
    net.mark_now()
    bad = (
        Ether(dst=STACK_MAC, src=net.my_mac, type=0x800)
        / IP(src=PEER_IP, dst=STACK_IP, chksum=0xBAD1)
        / TCP(sport=50060, dport=ECHO_PORT, flags="S", seq=1000)
    )
    net.send_l2(bad)
    net.expect_silence("SYN with bad IPv4 checksum")
    # Established connection: bad TCP checksum is silent, the
    # connection stays usable afterwards.
    iss, irs = handshake(net, 50061)
    net.mark_now()
    net.send(net.tcp(50061, ECHO_PORT, "PA", irs, iss + 1, b"x", chksum=0xBEEF))
    net.expect_silence("data with bad TCP checksum")
    send_data(net, 50061, irs, b"x")
    if echoed(net) != b"x":
        raise CheckFail("connection died after a bad-checksum segment")
    # Acknowledge the echo: an unacked reply retransmits at the RFC
    # 6298 initial 1 s base (ticket 8da92f8137) and the frame would
    # land in the UDP silence windows below.
    net.send(net.tcp(50061, ECHO_PORT, "A", irs + 1, iss + 2))
    # UDP: nonzero bad checksum drops. Zero checksum is legal IPv4
    # (RFC 768, project policy). A good one echoes.
    net.mark_now()
    net.send(UDP(sport=53, dport=ECHO_PORT, chksum=0xF00D) / Raw(b"u1"))
    net.expect_silence("UDP with bad checksum")
    net.mark_now()
    net.send(UDP(sport=53, dport=ECHO_PORT, chksum=0) / Raw(b"u2"))
    got = [
        bytes(f[UDP].payload) for f in net.answers() if UDP in f and f[UDP].dport == 53
    ]
    if got != [b"u2"]:
        raise CheckFail(f"UDP zero checksum must echo, got {got}")


def check_malformed_ipv4(net):
    """Malformed IPv4 headers and fragments drop silently."""

    def raw_ip(label, **ipkw):
        net.mark_now()
        pkt = (
            Ether(dst=STACK_MAC, src=net.my_mac, type=0x800)
            / IP(src=PEER_IP, dst=STACK_IP, **ipkw)
            / TCP(sport=50070, dport=ECHO_PORT, flags="S", seq=1000)
        )
        net.send_l2(pkt)
        net.expect_silence(label)

    raw_ip("IPv4 version 5", version=5)
    raw_ip("IPv4 IHL 4", ihl=4)
    raw_ip("IPv4 total length above frame length", len=9000)
    raw_ip("IPv4 total length below segment length", len=24)

    def frag(label, **ipkw):
        net.mark_now()
        pkt = (
            Ether(dst=STACK_MAC, src=net.my_mac, type=0x800)
            / IP(src=PEER_IP, dst=STACK_IP, id=4242, **ipkw)
            / Raw(load=b"frag-data-bytes")
        )
        net.send_l2(pkt)
        net.expect_silence(label)

    frag("first fragment", flags="MF", frag=0)
    frag("overlapping repeat fragment", flags="MF", frag=0)
    frag("overlap at offset 2", flags="MF", frag=2)
    frag("non-first fragment", frag=8)
    net.mark_now()
    net.send_l2(
        Ether(dst=STACK_MAC, src=net.my_mac, type=0x800)
        / IP(src=PEER_IP, dst=STACK_IP, id=4243, flags="MF", frag=0)
        / Raw(load=b"ab")
    )
    net.expect_silence("tiny fragment")
    # The listener must still answer clean unicast traffic.
    handshake(net, 50071)


def check_seq_overlap(net):
    """RFC 793bis 3.9 acceptance for duplicate and overlapping seq."""
    iss, irs = handshake(net, 50080)
    send_data(net, 50080, irs, b"AB")
    if echoed(net) != b"AB":
        raise CheckFail("first segment not echoed")
    # Acknowledge the echo (ticket 8da92f8137): an unacked reply
    # retransmits at the 1 s initial base into the windows below.
    net.send(net.tcp(50080, ECHO_PORT, "A", irs + 2, iss + 3))
    # Duplicate retransmit: exactly one repeated ACK, no new echo bytes.
    send_data(net, 50080, irs, b"A")
    net.expect_one("duplicate octet", want_ack(irs + 2))
    # Overlap straddling rcv_nxt: only the new octet is accepted.
    send_data(net, 50080, irs + 1, b"BC")
    got = net.answers()
    payloads = b"".join(bytes(f[TCP].payload) for f in got if TCP in f)
    if payloads != b"C":
        raise CheckFail(f"overlap must echo only the new octet, got {payloads!r}")
    acks = [f[TCP].ack for f in got if TCP in f]
    if not acks or max(acks) != irs + 3:
        raise CheckFail(f"rcv_nxt must be {irs + 3}, saw acks {acks}")
    # Stop the C echo from retransmitting into the next check.
    net.send(net.tcp(50080, ECHO_PORT, "A", irs + 3, iss + 4))


def check_flag_edges(net):
    """Flag policy: SYN+FIN discard, SYN+RST discard, bare segments on
    a listener get RST, high bits 0x40 and 0x80 are ignored."""
    net.mark_now()
    net.send(net.tcp(50090, ECHO_PORT, "SF", 1000, 0))
    net.expect_silence("SYN+FIN to listener")
    net.mark_now()
    net.send(net.tcp(50091, ECHO_PORT, "SR", 1000, 0))
    net.expect_silence("SYN+RST to listener")
    probe = {"sport": 50092, "dport": ECHO_PORT}
    net.mark_now()
    net.send(net.tcp(50092, ECHO_PORT, "A", 7, 7))
    net.expect_one("bare ACK to listener", want_rst_of(probe))
    probe = {"sport": 50093, "dport": ECHO_PORT}
    net.mark_now()
    net.send(net.tcp(50093, ECHO_PORT, "", 7, 0))
    net.expect_one("no-flags segment to listener", want_rst_of(probe))

    iss, irs = handshake(net, 50094)
    net.mark_now()
    net.send(net.tcp(50094, ECHO_PORT, "SF", irs, iss + 1))
    net.expect_silence("SYN+FIN to established")
    net.mark_now()
    net.send(net.tcp(50094, ECHO_PORT, "", 7, 0))
    net.expect_silence("no-flags segment to established")
    # Reserved bit (0x40) rides on a data segment: the policy is to
    # ignore it (RFC 9293 3.1), so the data must echo normally.
    net.mark_now()
    net.send(net.tcp(50094, ECHO_PORT, 0x40 | 0x10 | 0x08, irs, iss + 1, b"res"))
    if echoed(net) != b"res":
        raise CheckFail("reserved-bit data segment was not accepted")
    # The CWR bit (0x80, the legacy RFC 793 QUICK position) rides a data
    # segment the same way. This connection negotiated no ECN, so the bit
    # must be ignored (RFC 3168 5) and the data must echo.
    net.mark_now()
    net.send(net.tcp(50094, ECHO_PORT, 0x80 | 0x10 | 0x08, irs + 3, iss + 4, b"cwr"))
    if echoed(net) != b"cwr":
        raise CheckFail("CWR-bit data segment was not accepted")


def check_paws_old_drop(net):
    """RFC 7323 4.2.4.2: an old timestamp drops."""
    iss, irs = handshake(net, 50100)
    net.mark_now()
    net.send(net.tcp(50100, ECHO_PORT, "PA", irs, 0, b"one", options=tsopt(1000)))
    if echoed(net) != b"one":
        raise CheckFail("new timestamp was not accepted")
    # Acknowledge the echoed octets. A peer that never acknowledges
    # leaves the retransmit timer armed, and the base RTO of 3000 ms
    # (ticket 74978079ca) would retransmit the whole unacked window
    # into a later wait window.
    net.send(net.tcp(50100, ECHO_PORT, "A", irs + 3, iss + 4))
    time.sleep(0.15)  # let the acknowledge settle before the probe
    net.mark_now()
    net.send(net.tcp(50100, ECHO_PORT, "PA", irs + 3, 0, b"old", options=tsopt(500)))
    net.expect_silence("old timestamp")
    net.mark_now()
    net.send(net.tcp(50100, ECHO_PORT, "PA", irs + 3, 0, b"new", options=tsopt(1001)))
    if echoed(net) != b"new":
        raise CheckFail("connection died or stayed closed after PAWS drop")


def check_paws_wrap_accept(net):
    """RFC 7323 4.2.4.2 wrap case: a newer timestamp past 2^32-1
    accepts."""
    iss, irs = handshake(net, 50110)
    net.mark_now()
    net.send(net.tcp(50110, ECHO_PORT, "PA", irs, 0, b"hi", options=tsopt(0xFFFFFF00)))
    if echoed(net) != b"hi":
        raise CheckFail("first timestamp not accepted")
    # Acknowledge both echoes (ticket 8da92f8137): unacked replies
    # retransmit at the 1 s initial base into later check windows.
    net.send(net.tcp(50110, ECHO_PORT, "A", irs + 2, iss + 3))
    net.mark_now()
    net.send(
        net.tcp(50110, ECHO_PORT, "PA", irs + 2, 0, b"lo", options=tsopt(0x00000020))
    )
    if echoed(net) != b"lo":
        raise CheckFail("wrapped timestamp must be newer, not old")
    net.send(net.tcp(50110, ECHO_PORT, "A", irs + 4, iss + 5))


def check_syn_flood(net):
    """RFC 4987 pressure: the listener stays alive and the number of
    half-open children stays bounded. SYN-cookie defense is out of
    scope (DDoS ticket c3871e6327)."""
    iss, irs = handshake(net, 50120)  # survivor connection
    send_data(net, 50120, irs, b"s")
    if echoed(net) != b"s":
        raise CheckFail("survivor connection not usable")
    # Acknowledge the echo: the survivor must hold no unacked octet,
    # or its RTO (base 1000 ms, the RFC 6298 initial value, tickets
    # 74978079ca and 8da92f8137) retransmits into one of the waits
    # below.
    net.send(net.tcp(50120, ECHO_PORT, "A", irs + 1, iss + 2))
    time.sleep(0.15)  # let the acknowledge settle before the flood

    flood = list(range(51000, 51000 + max(8, FLOOD_SYNACKS + 2)))
    flood_mark = len(net.frames())
    for i, sport in enumerate(flood):
        net.send(net.tcp(sport, ECHO_PORT, "S", 1000 + i, 0))
    time.sleep(SETTLE)

    # ARP still answered during pressure: the listener is alive. The
    # probe asks for the stack address from an unused source, because
    # the container kernel holds no address on the device.
    net.mark_now()
    net.send_l2(
        Ether(dst="ff:ff:ff:ff:ff:ff", src=net.my_mac, type=0x0806)
        / ARP(op=1, hwsrc=net.my_mac, psrc=PROBE_IP, pdst=STACK_IP)
    )
    got = [f for f in net.wait_all(SETTLE) if ARP in f and f[ARP].op == 2]
    if not got:
        raise CheckFail("listener stopped answering ARP during the flood")

    # The survivor connection still echoes.
    send_data(net, 50120, irs + 1, b"t")
    if echoed(net) != b"t":
        raise CheckFail("survivor connection died during the flood")
    net.send(net.tcp(50120, ECHO_PORT, "A", irs + 2, iss + 3))

    # Bounded half-open state: the fixed descriptor table holds
    # POSIX_MAX_TCP_SOCKETS slots. The descriptors the stack under test
    # keeps open leave FLOOD_SYNACKS free, so that many flood SYNs find a
    # child slot and a SYN,ACK. The rest drop silently.
    synacks = [
        f
        for f in net.frames()[flood_mark:]
        if TCP in f
        and "S" in str(f[TCP].flags)
        and "A" in str(f[TCP].flags)
        and f[TCP].dport in flood
    ]
    # One SYN,ACK per half-open child: a child whose SYN,ACK the
    # flood never acknowledges retransmits it, and the RFC 6298 1 s
    # initial base (ticket 8da92f8137) moves those repeats into this
    # window. They are byte-identical, so count distinct destination
    # ports: the bound under test is child slots, not frames.
    distinct = {int(f[TCP].dport) for f in synacks}
    if len(distinct) != FLOOD_SYNACKS:
        raise CheckFail(
            f"want exactly {FLOOD_SYNACKS} SYN,ACK responses, got {len(distinct)}"
        )
    # Clean up: RST each counted child so its SYN,ACK retransmit
    # clock (1 s initial base, ticket 8da92f8137) stops before the
    # next checks open their sniff windows.
    for sport in sorted(distinct):
        seq = next(1000 + i for i, f in enumerate(flood) if f == sport)
        net.send(net.tcp(sport, ECHO_PORT, "RA", seq + 1, 0))


def check_timewait_lost_ack_retrans_fin(net):
    """Lost TIME_WAIT FIN-ACK triggers re-ACK on peer FIN retransmit."""
    iss, irs = handshake(net, 50130)
    send_data(net, 50130, irs, b"close")
    if echoed(net) != b"close":
        raise CheckFail("echo before FIN failed")
    irs += 5
    # Send FIN and check ACK + FIN close exchange, then simulate lost FIN-ACK by retransmitting FIN.
    net.mark_now()
    net.send(net.tcp(50130, ECHO_PORT, "FA", irs, iss + 1))
    replies = net.answers()
    if not any(
        TCP in f and "A" in str(f[TCP].flags) and f[TCP].ack == irs + 1 for f in replies
    ):
        raise CheckFail("peer FIN did not draw ACK")
    # Retransmitted FIN at irs must still draw an ACK even if previous ACK was lost.
    net.mark_now()
    net.send(net.tcp(50130, ECHO_PORT, "FA", irs, iss + 1))
    net.expect_one("retransmitted FIN re-ACK", want_ack(irs + 1))


def check_pmtu_forged_quote(net):
    """RFC 5927 4.1: a forged or out-of-window Frag Needed quote must
    not change PMTU. A 1400-byte echo keeps returning whole."""

    def quote(sport, seq):
        # Quote a frame the stack would send: ECHO_PORT to the peer.
        # The Raw builder leaves IP.proto at zero, so the outer header
        # states proto 1 (ICMP) explicitly.
        inner = bytes(
            IP(src=STACK_IP, dst=PEER_IP)
            / TCP(sport=ECHO_PORT, dport=sport, flags="A", seq=seq)
        )
        net.send_l2(
            Ether(dst=STACK_MAC, src=net.my_mac, type=0x800)
            / IP(src=PEER_IP, dst=STACK_IP, proto=1)
            / frag_needed(576, inner)
        )

    iss, irs = handshake(net, 50140)
    big = b"m" * 1400
    send_data(net, 50140, irs, big)
    if echoed(net) != big:
        raise CheckFail("baseline 1400-byte echo did not return whole")
    irs += len(big)
    # Ack the echo: an unacked reply retransmits into the probe windows.
    net.send(net.tcp(50140, ECHO_PORT, "A", irs, iss + 1 + len(big)))

    # Out-of-window quote on the live connection.
    net.mark_now()
    quote(50140, iss + 100000)
    net.expect_silence("out-of-window Frag Needed quote")
    # Quote of a 4-tuple that names no connection.
    net.mark_now()
    quote(50141, 12345)
    net.expect_silence("quote of a nonexistent connection")
    # No clamp happened: the same large echo still returns whole.
    send_data(net, 50140, irs, big)
    if echoed(net) != big:
        raise CheckFail("a forged quote lowered the effective MTU")


def check_frag_policy_pin(net):
    """TCP-shaped IPv4 fragments create no connection state and move
    no live connection."""
    # A SYN with MF set must not draw a SYN,ACK.
    net.mark_now()
    net.send_l2(
        Ether(dst=STACK_MAC, src=net.my_mac, type=0x800)
        / IP(src=PEER_IP, dst=STACK_IP, flags="MF", frag=0)
        / TCP(sport=50150, dport=ECHO_PORT, flags="S", seq=1000)
    )
    net.expect_silence("SYN fragment with MF")
    # On a live connection, MF data segments and tail fragments drop
    # silently and cannot move the receive sequence.
    iss, irs = handshake(net, 50151)
    net.mark_now()
    net.send_l2(
        Ether(dst=STACK_MAC, src=net.my_mac, type=0x800)
        / IP(src=PEER_IP, dst=STACK_IP, flags="MF", frag=0)
        / net.tcp(50151, ECHO_PORT, "PA", irs, iss + 1, b"fragdata")
    )
    net.expect_silence("MF data fragment on a live connection")
    net.mark_now()
    net.send_l2(
        Ether(dst=STACK_MAC, src=net.my_mac, type=0x800)
        / IP(src=PEER_IP, dst=STACK_IP, frag=1)
        / Raw(load=b"tail-bytes")
    )
    net.expect_silence("tail fragment at offset 8")
    # The connection and the listener stayed intact.
    send_data(net, 50151, irs, b"alive")
    if echoed(net) != b"alive":
        raise CheckFail("fragment probes damaged the live connection")
    # Ack the echo so no retransmit leaks into the listener probe.
    net.send(net.tcp(50151, ECHO_PORT, "A", irs + 5, iss + 6))
    handshake(net, 50152)


def check_icmp_redirect_ignore(net):
    """ICMP host and network Redirects cause no reply and change no
    path state."""
    iss, irs = handshake(net, 50160)
    send_data(net, 50160, irs, b"before")
    if echoed(net) != b"before":
        raise CheckFail("baseline echo failed")
    # Ack the echo: an unacked reply retransmits into the probe windows.
    net.send(net.tcp(50160, ECHO_PORT, "A", irs + 6, iss + 7))
    irs += 6
    for code in (0, 1, 2, 3):
        net.mark_now()
        net.send(
            ICMP(type=5, code=code, gw=PROBE_IP)
            / IP(src=PEER_IP, dst=STACK_IP)
            / TCP(sport=50160, dport=ECHO_PORT, flags="A", seq=irs)
        )
        net.expect_silence(f"ICMP Redirect code {code}")
    # A self-targeted Redirect is inert as well.
    net.mark_now()
    net.send(ICMP(type=5, code=1, gw=STACK_IP))
    net.expect_silence("self-targeted ICMP Redirect")
    # The path to the echo service did not change.
    send_data(net, 50160, irs, b"after")
    if echoed(net) != b"after":
        raise CheckFail("echo broke after ICMP Redirects")


def check_echo_reply_flood(net):
    """Echo traffic must not amplify. The stack answers Echo Requests
    at most once each and never answers an Echo Reply."""
    reqs = 120
    net.mark_now()
    for i in range(reqs):
        net.send_l2(
            Ether(dst=STACK_MAC, src=net.my_mac, type=0x800)
            / IP(src=PEER_IP, dst=STACK_IP)
            / ICMP(id=i, seq=0)
        )
    outs = net.answers(wait=SILENCE + 1.0)
    reps = [f for f in outs if ICMP in f and f[ICMP].type == 0]
    if len(reps) > reqs:
        raise CheckFail(f"amplification: {len(reps)} replies to {reqs} requests")
    # Echo Replies must reflect nothing back.
    net.mark_now()
    for i in range(40):
        net.send_l2(
            Ether(dst=STACK_MAC, src=net.my_mac, type=0x800)
            / IP(src=PEER_IP, dst=STACK_IP)
            / ICMP(type=0, id=i, seq=0)
        )
    net.expect_silence("flood of ICMP Echo Replies", wait=SILENCE)


def check_sack_panic_shape(net):
    """A five-block reversed SACK option inside a 60-byte header must
    not kill the connection or the service."""
    iss, irs = handshake(net, 50170)
    blocks = b"".join(struct.pack(">II", 7000 + k, 7000 - k) for k in range(5))
    sack5 = (4, blocks)  # kind 4, value 40 bytes: option length 42
    net.mark_now()
    net.send(net.tcp(50170, ECHO_PORT, "A", irs, iss + 1, options=[sack5]))
    outs = net.answers()
    for f in outs:
        t = f[TCP] if TCP in f else None
        if t is None:
            raise CheckFail(f"unexpected reply {describe(f)}")
        if "R" in str(t.flags) or len(t.payload) != 0:
            raise CheckFail(f"SACK shape broke the connection: {describe(f)}")
    # The option spills past the capped data offset, so the count of
    # octets it consumed is unknown. A retransmission-shaped probe at
    # the receive edge must still deliver its new octets: RFC 793bis
    # 3.9 accepts the part above RCV.NXT.
    send_data(net, 50170, irs, b"R" * 8)
    got = echoed(net)
    if b"R" not in got:
        raise CheckFail("connection not recoverable after the SACK shape")
    net.send(net.tcp(50170, ECHO_PORT, "A", irs + 8, iss + 1 + len(got)))
    # Normal service resumes on the same connection.
    send_data(net, 50170, irs + 8, b"alive")
    if echoed(net) != b"alive":
        raise CheckFail("echo broke after the SACK shape")
    net.send(net.tcp(50170, ECHO_PORT, "A", irs + 13, iss + 6 + len(got)))

    # A fresh MSS-48 connection survives the same option too.
    net.mark_now()
    net.send(net.tcp(50171, ECHO_PORT, "S", 1000, 0, options=[("MSS", 48)]))
    syn = net.expect_one(
        "MSS-48 SYN",
        lambda f: None if "SA" in str(f[TCP].flags) else "want SYN,ACK",
    )
    iss2 = syn[TCP].seq
    net.send(net.tcp(50171, ECHO_PORT, "A", 1001, iss2 + 1))
    net.send(net.tcp(50171, ECHO_PORT, "A", 1001, iss2 + 1, options=[sack5]))
    send_data(net, 50171, 1001, b"R" * 8)
    got2 = echoed(net)
    if b"R" not in got2:
        raise CheckFail("MSS-48 connection not recoverable after the SACK shape")
    net.send(net.tcp(50171, ECHO_PORT, "A", 1009, iss2 + 1 + len(got2)))
    send_data(net, 50171, 1009, b"ab")
    if echoed(net) != b"ab":
        raise CheckFail("MSS-48 echo broke after the SACK shape")


def _tfo_opt(f):
    """The kind-34 (Fast Open) option value of a received frame as raw
    octets, or None when absent. Read the option area of the raw TCP
    header directly: this scapy build dissects kind 34 natively, and
    its field split returns ints or tuples, not wire octets. The raw
    bytes are the contract the stack wrote. [Ticket 2fea09befc]"""
    t = f[TCP] if TCP in f else None
    if t is None:
        return None
    raw = bytes(t)
    doff = (raw[12] >> 4) * 4
    if doff < 20:
        return None
    i = 20
    end = min(doff, len(raw))
    while i + 2 <= end:
        kind = raw[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        ln = raw[i + 1]
        if ln < 2:
            break
        if kind == 34:
            return raw[i + 2 : i + ln]
        i += ln
    return None


def _tfo_wait(net, sport, want, wait=SETTLE):
    """One stack frame on the probe's port that passes want(f),
    ignoring late or duplicated frames from other connections.
    [Ticket 2fea09befc]"""
    deadline = time.time() + wait
    while time.time() < deadline:
        for f in net.answers(0.3):
            t = f[TCP] if TCP in f else None
            if t is not None and t.dport == sport and want(f):
                return f
    raise CheckFail(f"no frame for sport {sport} within {wait} s")


def _tfo_want(flags):
    return lambda f: flags in str(f[TCP].flags)


def _tfo_echo(net, sport, timeout=3.0):
    """Echoed payload on sport, collected across the wait window.
    answers() does not consume frames, so each sequence number is
    counted once. After the first byte, keep draining briefly so a
    burst split across frames reassembles. [Ticket 2fea09befc]"""
    out = b""
    seen = set()
    deadline = time.time() + timeout
    while time.time() < deadline:
        for f in net.answers(0.3):
            t = f[TCP] if TCP in f else None
            if t is not None and t.dport == sport and len(t.payload) > 0:
                if t.seq not in seen:
                    seen.add(t.seq)
                    out += bytes(t.payload)
        if out:
            deadline = min(deadline, time.time() + 0.6)
    return out


def check_tfo_no_cookie(net):
    """Fast Open cookie request (RFC 7413 4.2.1): a SYN whose kind-34
    option carries no value earns a SYN,ACK whose kind-34 option holds
    an 8-octet cookie, and the connection behaves like any other. A
    malformed kind-34 length is ignored: the SYN,ACK stays cookie-free.
    [Ticket 2fea09befc]"""
    net.mark_now()
    net.send(net.tcp(50180, ECHO_PORT, "S", 1000, 0, options=[(34, b"")]))
    syn = _tfo_wait(net, 50180, _tfo_want("SA"), wait=2.0)
    grant = _tfo_opt(syn)
    if grant is None or len(grant) != 8:
        raise CheckFail(
            f"SYN,ACK carries no 8-octet Fast Open cookie ({describe(syn)})"
        )
    iss = syn[TCP].seq
    net.send(net.tcp(50180, ECHO_PORT, "A", 1001, iss + 1))
    time.sleep(0.15)  # one service loop to accept the child
    send_data(net, 50180, 1001, b"cookie-conn")
    if _tfo_echo(net, 50180) != b"cookie-conn":
        raise CheckFail("cookie-request connection did not echo normally")

    # Malformed shape: Length 3 is odd, off the RFC 7413 erratum 4238
    # grid. The option is ignored; the SYN,ACK answers without a
    # cookie and the handshake proceeds.
    net.send(net.tcp(50181, ECHO_PORT, "S", 2000, 0, options=[(34, b"\xaa")]))
    syn2 = _tfo_wait(net, 50181, _tfo_want("SA"), wait=2.0)
    if _tfo_opt(syn2) is not None:
        raise CheckFail("malformed kind-34 option earned a cookie")
    iss2 = syn2[TCP].seq
    if syn2[TCP].ack != 2001:
        raise CheckFail(f"malformed-option SYN,ACK acks early data: {syn2[TCP].ack}")
    net.send(net.tcp(50181, ECHO_PORT, "A", 2001, iss2 + 1))
    time.sleep(0.15)
    send_data(net, 50181, 2001, b"malformed-ok")
    if _tfo_echo(net, 50181) != b"malformed-ok":
        raise CheckFail("malformed-option connection did not echo normally")


def check_tfo_valid_cookie(net):
    """Fast Open early open (RFC 7413 4.2.1): the earned cookie plus a
    request on a fresh SYN opens the connection early. The SYN,ACK
    acknowledges the delivered octets, carries no new cookie
    (4.1.1.1), and the request echoes back. A Fast Open child is
    readable before the final ACK, so the echo may ride ahead of it.
    [Ticket 2fea09befc]"""
    # Phase 1: earn the cookie on one connection.
    net.mark_now()
    net.send(net.tcp(50182, ECHO_PORT, "S", 1000, 0, options=[(34, b"")]))
    syn = _tfo_wait(net, 50182, _tfo_want("SA"), wait=2.0)
    grant = _tfo_opt(syn)
    if grant is None or len(grant) != 8:
        raise CheckFail(f"no Fast Open cookie to earn ({describe(syn)})")
    iss1 = syn[TCP].seq
    net.send(net.tcp(50182, ECHO_PORT, "A", 1001, iss1 + 1))
    time.sleep(0.1)

    # Phase 2: same peer address, fresh port, cookie + request on the
    # SYN. The stack authenticates the cookie against the peer address.
    payload = b"GET /tfo HTTP/1.0\r\n\r\nearly-data-payload-0123456789"
    net.mark_now()
    net.send(
        net.tcp(50183, ECHO_PORT, "S", 5000, 0, payload=payload, options=[(34, grant)])
    )
    syn2 = _tfo_wait(net, 50183, _tfo_want("SA"), wait=2.0)
    t2 = syn2[TCP]
    if t2.ack != 5000 + 1 + len(payload):
        raise CheckFail(
            f"early SYN,ACK does not acknowledge the request: want "
            f"ack={5000 + 1 + len(payload)}, got {t2.ack}"
        )
    if _tfo_opt(syn2) is not None:
        raise CheckFail("granted open re-offered a cookie (RFC 7413 4.1.1.1)")
    iss2 = t2.seq
    # Keep the mark set at the early-SYN send: the echo may already be
    # in the capture while the final ACK travels.
    net.send(net.tcp(50183, ECHO_PORT, "A", 5001 + len(payload), iss2 + 1))
    got = _tfo_echo(net, 50183)
    if got != payload:
        raise CheckFail(f"early request not echoed exactly: got {got!r}")


def check_tfo_bad_cookie(net):
    """Forged cookie (RFC 7413 3.2.2 / 5.2): a kind-34 cookie the
    stack never issued completes the plain handshake, acknowledges
    only the SYN, carries no option, and its early bytes are silently
    discarded. The connection echoes only data that arrives for real.
    [Ticket 2fea09befc]"""
    payload = b"early-bytes-that-must-be-discarded!"
    forged = bytes((0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33))
    net.mark_now()
    net.send(
        net.tcp(50184, ECHO_PORT, "S", 9000, 0, payload=payload, options=[(34, forged)])
    )
    syn = _tfo_wait(net, 50184, _tfo_want("SA"), wait=2.0)
    t = syn[TCP]
    if t.ack != 9001:
        raise CheckFail(f"forged cookie acknowledged the early data: ack={t.ack}")
    if _tfo_opt(syn) is not None:
        raise CheckFail("forged cookie earned a Fast Open grant")
    iss = t.seq
    net.mark_now()
    net.send(net.tcp(50184, ECHO_PORT, "A", 9001, iss + 1))
    # The discarded early data must not surface now the connection is
    # open (the discard must have happened, not just the ack).
    if _tfo_echo(net, 50184, timeout=1.5):
        raise CheckFail("discarded early data surfaced after the handshake")
    send_data(net, 50184, 9001, payload)
    if _tfo_echo(net, 50184) != payload:
        raise CheckFail("connection after a forged cookie does not echo")


def _tfo_send_ctrl(net, cmd):
    net.send(UDP(sport=50190, dport=9) / Raw(load=cmd))


def _tfo_wait_from_stack(net, dport, want, wait=3.0):
    deadline = time.time() + wait
    while time.time() < deadline:
        for f in net.answers(0.25):
            t = f[TCP] if TCP in f else None
            if t is not None and t.dport == dport and want(f):
                return f
    raise CheckFail(f"no stack frame to dport {dport} within {wait} s")


def check_tfo_client_cookie_early(net):
    """Client TFO Stage B wire pin [Ticket b11a904f5e]:
    1) tfo_connect with cold cache emits SYN with empty kind-34 option.
    2) SYN,ACK with 8-octet cookie caches it and completes the handshake.
    3) Second tfo_connect emits SYN with the cached 8-octet kind-34 cookie
       plus the early payload bytes on the SYN.
    """
    cookie = bytes((0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88))
    dport = 50200
    payload = b"hello-tfo-client"

    net.mark_now()
    _tfo_send_ctrl(net, f"tfo_connect {PEER_IP} {dport} {payload.decode()}".encode())
    syn1 = _tfo_wait_from_stack(net, dport, lambda f: "S" in str(f[TCP].flags) and "A" not in str(f[TCP].flags))
    opt1 = _tfo_opt(syn1)
    if opt1 != b"":
        raise CheckFail(f"first client SYN did not carry empty kind-34 request: {opt1!r}")
    if len(syn1[TCP].payload) != 0:
        raise CheckFail("first client SYN carried payload without cached cookie")
    sport1 = syn1[TCP].sport
    ciss1 = syn1[TCP].seq
    net.send(net.tcp(dport, sport1, "SA", 7000, ciss1 + 1, options=[(34, cookie)]))
    _tfo_wait_from_stack(net, dport, lambda f: "A" in str(f[TCP].flags))
    _tfo_send_ctrl(net, b"close")
    time.sleep(0.15)

    net.mark_now()
    _tfo_send_ctrl(net, f"tfo_connect {PEER_IP} {dport} {payload.decode()}".encode())
    syn2 = _tfo_wait_from_stack(net, dport, lambda f: "S" in str(f[TCP].flags) and "A" not in str(f[TCP].flags))
    opt2 = _tfo_opt(syn2)
    if opt2 != cookie:
        raise CheckFail(f"second client SYN did not carry cached cookie: got {opt2!r}")
    got_early = bytes(syn2[TCP].payload)
    if got_early != payload:
        raise CheckFail(f"second client SYN early payload mismatch: got {got_early!r}")
    sport2 = syn2[TCP].sport
    ciss2 = syn2[TCP].seq
    net.send(net.tcp(dport, sport2, "SA", 8000, ciss2 + 1 + len(payload)))
    _tfo_wait_from_stack(net, dport, lambda f: "A" in str(f[TCP].flags))
    _tfo_send_ctrl(net, b"close")


def check_tfo_client_fallback(net):
    """Client TFO one-shot RTO fallback [Ticket b11a904f5e]:
    After earning a cookie, a blackholed TFO SYN retransmits once as a plain
    SYN with no kind-34 option and no payload, and forgets the cookie.
    """
    cookie = bytes((0xAA, 0xBB, 0xCC, 0xDD, 0x10, 0x20, 0x30, 0x40))
    dport = 50201
    payload = b"fallback-early"

    net.mark_now()
    _tfo_send_ctrl(net, f"tfo_connect {PEER_IP} {dport} {payload.decode()}".encode())
    syn1 = _tfo_wait_from_stack(net, dport, lambda f: "S" in str(f[TCP].flags) and "A" not in str(f[TCP].flags))
    net.send(net.tcp(dport, syn1[TCP].sport, "SA", 9000, syn1[TCP].seq + 1, options=[(34, cookie)]))
    _tfo_wait_from_stack(net, dport, lambda f: "A" in str(f[TCP].flags))
    _tfo_send_ctrl(net, b"close")
    time.sleep(0.15)

    net.mark_now()
    _tfo_send_ctrl(net, f"tfo_connect {PEER_IP} {dport} {payload.decode()}".encode())
    syn2 = _tfo_wait_from_stack(net, dport, lambda f: "S" in str(f[TCP].flags) and "A" not in str(f[TCP].flags))
    if _tfo_opt(syn2) != cookie or bytes(syn2[TCP].payload) != payload:
        raise CheckFail("second SYN did not start as TFO with cookie + payload")
    # Drop syn2 silently; wait for RTO fallback plain SYN.
    net.mark_now()
    syn_fb = _tfo_wait_from_stack(net, dport, lambda f: "S" in str(f[TCP].flags) and "A" not in str(f[TCP].flags), wait=4.0)
    if _tfo_opt(syn_fb) is not None:
        raise CheckFail(f"fallback SYN still carried kind-34 option: {_tfo_opt(syn_fb)!r}")
    if len(syn_fb[TCP].payload) != 0:
        raise CheckFail("fallback SYN still carried early payload")
    _tfo_send_ctrl(net, b"close")


CHECKS = {
    "baseline_echo": check_baseline_echo,
    "rst_offedge_challenge": check_rst_offedge_challenge,
    "rst_edge_reset": check_rst_edge_reset,
    "rst_offwindow_silent": check_rst_offwindow_silent,
    "closed_port_rst": check_closed_port_rst,
    "listen_rst_stray_ack": check_listen_rst_stray_ack,
    "listen_rst_flag_mix": check_listen_rst_flag_mix,
    "broadcast_no_answer": check_broadcast_no_answer,
    "bad_checksums": check_bad_checksums,
    "malformed_ipv4": check_malformed_ipv4,
    "seq_overlap": check_seq_overlap,
    "flag_edges": check_flag_edges,
    "paws_old_drop": check_paws_old_drop,
    "paws_wrap_accept": check_paws_wrap_accept,
    "syn_flood": check_syn_flood,
    "timewait_lost_ack_retrans_fin": check_timewait_lost_ack_retrans_fin,
    "pmtu_forged_quote": check_pmtu_forged_quote,
    "frag_policy_pin": check_frag_policy_pin,
    "icmp_redirect_ignore": check_icmp_redirect_ignore,
    "echo_reply_flood": check_echo_reply_flood,
    "sack_panic_shape": check_sack_panic_shape,
    "tfo_no_cookie": check_tfo_no_cookie,
    "tfo_valid_cookie": check_tfo_valid_cookie,
    "tfo_bad_cookie": check_tfo_bad_cookie,
    "tfo_client_cookie_early": check_tfo_client_cookie_early,
    "tfo_client_fallback": check_tfo_client_fallback,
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
    except Exception as why:  # noqa: BLE001 - the gate wants one line
        reason = f"unexpected {type(why).__name__}: {why}"
    else:
        reason = ""
    finally:
        net.stop()
        wrpcap(f"{outdir}/{name}.pcap", net.frames())
    if reason:
        print(f"FAIL scapy/{name}: {reason}")
        return 1
    print(f"PASS scapy/{name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
