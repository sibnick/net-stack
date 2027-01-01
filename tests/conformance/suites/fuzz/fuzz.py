#!/usr/bin/env python3
"""Frame mutation fuzzer for the live NetKraft stack (ticket
f399c309c6). Runs INSIDE the harness container, started by run.sh:

    python3 fuzz.py [--secs N] [--seed N] [--out DIR] [--replay FILE]

The harness mediator owns the runner, so the runner also hosts the
fuzzer. One tapnet runner serves a whole session. The corpus seeds
come from three sources: a live Scapy exchange against the runner,
captures taken while two pinned packetdrill scripts run, and the
in-tree .pkt traces under tests/packets/. The fuzzer then injects
mutated frames onto nktap0 through AF_PACKET.

Mutations cover the Ethernet, IPv4, and TCP layers: length, flags,
options, sequence space, and fragmentation. Checksum handling runs
last: repair, leave stale, or corrupt.

The fuzzer watches the runner two ways. A dead runner process is a
crash. A live runner that stops answering a clean liveness probe is a
hang. Either one stops the loop, saves the last 1000 frames of the
ring in the output directory, and writes a replay recipe for triage.

Coverage tracks two dimensions: the TCP state each injected frame
targets, and the mutation branch that produced it. The report prints
both counters.

Reproduce a saved incident:

    bash tests/conformance/run.sh python3 \
        /netkraft/tests/conformance/suites/fuzz/fuzz.py \
        --replay /artifacts/fuzz/crash-1.jsonl
"""

import argparse
import base64
import json
import os
import random
import signal
import socket
import subprocess
import sys
import threading
import time
from collections import Counter, OrderedDict, deque

from scapy.all import (
    ARP,
    Ether,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6NDOptSrcLLAddr,
    ICMPv6ND_NS,
    IP,
    IPv6,
    IPv6ExtHdrRouting,
    Raw,
    TCP,
    UDP,
    conf,
    wrpcap,
)

DEV = "nktap0"
RUNNER = "/netkraft/build/conformance/bin/netkraft_tapnet"
PKT_DIR = "/netkraft/tests/packets"
PKTD_DIR = "/netkraft/tests/conformance/suites/packetdrill"
SCENARIO_DIR = "/netkraft/tests/conformance/suites/fuzz/scenarios"
STACK_IP = "10.88.0.2"
STACK_IP6 = "fd00:88::2"
STACK_MAC = "02:00:00:00:00:02"
PEER_IP = "10.88.0.1"
PEER_IP6 = "fd00:88::1"
ECHO_PORT = 7
PKTD_REMOTE = "192.0.2.55"

RING_CAP = 1000  # frames saved when an incident stops the loop
MAX_WIRE = 1500  # tap MTU: AF_PACKET refuses larger sends, and below 14
SYN_SEQ = 1000  # sequence base for every fuzzer SYN
POOL_BASE, POOL_TOP = 49152, 49999  # SYN source ports the loop rewrites to
PROBE_BASE, PROBE_TOP = 55000, 55999  # liveness-probe source ports
PROBE_EVERY = 75  # probe after this many injections ...
PROBE_GAP = 8.0  # ... or after this many seconds, whichever first
PROBE_WAIT = 1.6  # wait for one probe answer step
SETTLE = 0.4  # settle window after a capture phase step

conf.verb = 0


def be16(b, o):
    return (b[o] << 8) | b[o + 1]


def put16(b, o, v):
    b[o] = (v >> 8) & 0xFF
    b[o + 1] = v & 0xFF


def be32(b, o):
    return (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]


def put32(b, o, v):
    v &= 0xFFFFFFFF
    b[o] = (v >> 24) & 0xFF
    b[o + 1] = (v >> 16) & 0xFF
    b[o + 2] = (v >> 8) & 0xFF
    b[o + 3] = v & 0xFF


def ones_sum(b):
    """One's complement of the 16-bit one's complement sum, the RFC
    1071 checksum over raw bytes."""
    total = 0
    for k in range(0, len(b) - 1, 2):
        total += (b[k] << 8) | b[k + 1]
    if len(b) % 2:
        total += b[-1] << 8
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def wrong(v):
    """A stored checksum that never verifies and is never zero, the
    same rule as Mediator.wrongChecksum in mediator.d."""
    bumped = (v + 1) & 0xFFFF
    return bumped if bumped else 1


def tcp_offsets(w):
    """Locate the TCP header of a raw frame. Returns (ihl, l4) only
    when the frame parses as IPv4 carrying proto 6 with a 20-byte
    window; None otherwise. Sizes follow the header fields."""
    if len(w) < 34 or be16(w, 12) != 0x0800 or (w[14] >> 4) != 4:
        return None
    ihl = (w[14] & 0xF) * 4
    if ihl < 20 or 14 + ihl > len(w) or w[23] != 6:
        return None
    l4 = 14 + ihl
    if len(w) < l4 + 20:
        return None
    return ihl, l4


def ip_cksum(w):
    """Recompute the IPv4 header checksum in place."""
    ihl = (w[14] & 0xF) * 4
    put16(w, 24, 0)
    put16(w, 24, ones_sum(w[14 : 14 + ihl]))


def ipv6_present(w):
    return len(w) >= 54 and be16(w, 12) == 0x86DD


def ipv6_l4_offsets(w):
    """Locate the upper-layer header of an IPv6 Ethernet frame.
    Returns (next_header, l4_offset, end_offset), or None when the
    frame is truncated, malformed, or a non-first fragment."""
    if not ipv6_present(w) or (w[14] >> 4) != 6:
        return None
    end = 54 + be16(w, 18)
    if end > len(w):
        return None
    nh = w[20]
    off = 54
    for _ in range(8):
        if nh in (0, 43, 60):
            if off + 8 > end:
                return None
            hlen = (w[off + 1] + 1) * 8
            if off + hlen > end:
                return None
            nh = w[off]
            off += hlen
        elif nh == 44:
            if off + 8 > end:
                return None
            frag_off = be16(w, off + 2) & 0xFFF8
            if frag_off != 0:
                return None
            nh = w[off]
            off += 8
        else:
            return nh, off, end
    return None


def repair(w):
    """Restore IPv4 header and transport checksums, or IPv6 transport
    checksums (TCPv6, UDPv6, ICMPv6), after structural edits."""
    if len(w) < 34:
        return
    etype = be16(w, 12)
    if etype == 0x86DD:
        loc6 = ipv6_l4_offsets(w)
        if loc6 is None:
            return
        nh, l4, end = loc6
        seg_len = end - l4
        if nh == 6 and seg_len >= 20:
            put16(w, l4 + 16, 0)
            pseudo = bytes(w[22:54]) + seg_len.to_bytes(4, "big") + bytes([0, 0, 0, 6])
            put16(w, l4 + 16, ones_sum(pseudo + bytes(w[l4:end])))
        elif nh == 17 and seg_len >= 8:
            put16(w, l4 + 6, 0)
            pseudo = bytes(w[22:54]) + seg_len.to_bytes(4, "big") + bytes([0, 0, 0, 17])
            csum = ones_sum(pseudo + bytes(w[l4:end]))
            put16(w, l4 + 6, csum if csum else 0xFFFF)
        elif nh == 58 and seg_len >= 4:
            put16(w, l4 + 2, 0)
            pseudo = bytes(w[22:54]) + seg_len.to_bytes(4, "big") + bytes([0, 0, 0, 58])
            put16(w, l4 + 2, ones_sum(pseudo + bytes(w[l4:end])))
        return
    if etype != 0x0800 or (w[14] >> 4) != 4:
        return
    ihl = (w[14] & 0xF) * 4
    if ihl < 20 or 14 + ihl > len(w):
        return
    ip_cksum(w)
    proto = w[23]
    if be16(w, 20) & 0x1FFF:  # non-first fragment: no transport checksum
        return
    end = 14 + be16(w, 16)
    if end > len(w) or end < 14 + ihl:
        return
    l4 = 14 + ihl
    pseudo = bytes(w[26:34]) + bytes([0, proto])
    if proto == 6 and end >= l4 + 20:
        put16(w, l4 + 16, 0)
        seg = bytes(w[l4:end])
        head = pseudo + len(seg).to_bytes(2, "big")
        put16(w, l4 + 16, ones_sum(head + seg))
    elif proto == 17 and end >= l4 + 8:
        put16(w, l4 + 6, 0)
        seg = bytes(w[l4:end])
        head = pseudo + len(seg).to_bytes(2, "big")
        put16(w, l4 + 6, ones_sum(head + seg))


def tcp_of(raw):
    """The scapy TCP layer of a raw frame, or None when the frame is
    not dissectible as IPv4 or IPv6 over TCP."""
    try:
        pkt = Ether(raw)
    except Exception:  # noqa: BLE001 - any dissect noise reads as no-TCP
        return None
    if (IP not in pkt and IPv6 not in pkt) or TCP not in pkt:
        return None
    return pkt[TCP]


def describe(raw):
    """One short line for a failure message."""
    t = tcp_of(raw)
    if t is not None:
        pkt = Ether(raw)
        if IPv6 in pkt:
            ip6 = pkt[IPv6]
            return (
                f"TCP6 [{ip6.src}]:{t.sport}->[{ip6.dst}]:{t.dport} "
                f"flags={t.flags} seq={t.seq} len={len(t.payload)}"
            )
        ip = pkt[IP]
        return (
            f"TCP {ip.src}:{t.sport}->{ip.dst}:{t.dport} "
            f"flags={t.flags} seq={t.seq} len={len(t.payload)}"
        )
    try:
        pkt = Ether(raw)
        if IPv6 in pkt:
            return f"IPv6 {pkt[IPv6].src}->{pkt[IPv6].dst} nh={pkt[IPv6].nh}"
        if IP in pkt:
            return f"IP {pkt[IP].src}->{pkt[IP].dst} proto={pkt[IP].proto}"
        return pkt.summary()
    except Exception:  # noqa: BLE001
        return f"raw {len(raw)} bytes"


def label_state(raw):
    """The TCP state an inbound frame targets, the first coverage
    dimension. Non-TCP frames get a coarse label."""
    if len(raw) < 14:  # below one Ethernet header: no layer survives
        return "corrupt-l2"
    try:
        pkt = Ether(raw)
    except Exception:  # noqa: BLE001
        return "corrupt-l2"
    if IP not in pkt and IPv6 not in pkt:
        return "non-ip"
    if TCP not in pkt:
        if IPv6 in pkt and pkt[IPv6].nh == 58:
            return "icmpv6"
        return "non-tcp"
    flags = int(pkt[TCP].flags)
    if flags & 0x02 and not flags & 0x10:
        return "listen"
    if flags & 0x02 and flags & 0x10:
        return "syn-received"
    if flags & 0x04:
        return "any-reset"
    if flags & 0x01:
        return "close-wait"
    if len(pkt[TCP].payload):
        return "established"
    if flags & 0x10:
        return "established"
    return "no-flags"


ALL_STATES = [  # coverage table rows; wire-reachable states only
    "listen",
    "syn-received",
    "established",
    "close-wait",
    "any-reset",
    "no-flags",
    "icmpv6",
    "non-tcp",
    "non-ip",
]


def b_eth_type(rng, w):
    put16(
        w,
        12,
        rng.choice([0x0800, 0x0806, 0x0835, 0x86DD, 0x8847, rng.randrange(0x10000)]),
    )
    return True


def b_eth_dst(rng, w):
    w[0:6] = rng.choice(
        [
            b"\xff\xff\xff\xff\xff\xff",
            b"\x01\x80\xc2\x00\x00\x00",
            bytes([rng.choice([0x01, 0x03])])
            + bytes(rng.randrange(256) for _ in range(5)),
        ]
    )
    return True


def b_eth_trunc(rng, w):
    if len(w) <= 20:
        return False
    # 14 is the floor: AF_PACKET refuses anything below one complete
    # Ethernet header, so L2-incomplete frames cannot reach the stack.
    keep = rng.choice([14, 20, 34, rng.randrange(15, len(w))])
    del w[max(1, min(keep, len(w) - 1)) :]
    return True


def ip_present(w):
    return len(w) >= 34 and be16(w, 12) == 0x0800


def b_ip_version(rng, w):
    if not ip_present(w):
        return False
    w[14] = (rng.choice([0, 4, 5, 6, 7, 9, 13, 14, 15]) << 4) | (w[14] & 0x0F)
    return True


def b_ip_ihl(rng, w):
    if not ip_present(w):
        return False
    w[14] = (w[14] & 0xF0) | rng.choice([0, 1, 2, 3, 4, 6, 9, 0xF])
    return True


def b_ip_totlen(rng, w):
    if not ip_present(w):
        return False
    put16(
        w,
        16,
        rng.choice(
            [
                0,
                20,
                21,
                27,
                28,
                40,
                59,
                len(w) - 14 + rng.choice([-1, 1, 3]),
                65535,
                rng.randrange(28, 1514),
            ]
        ),
    )
    return True


def b_ip_id(rng, w):
    if not ip_present(w):
        return False
    put16(w, 18, rng.choice([0, 1, 0xFFFF, rng.randrange(0x10000)]))
    return True


def b_ip_flags(rng, w):
    if not ip_present(w):
        return False
    off = be16(w, 20) & 0x1FFF
    put16(w, 20, (rng.choice([0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7]) << 13) | off)
    return True


def b_ip_frag(rng, w):
    if not ip_present(w):
        return False
    flags = be16(w, 20) & 0xE000
    put16(
        w, 20, flags | rng.choice([1, 2, 3, 7, 8, 512, 8190, 8191, rng.randrange(8192)])
    )
    return True


def b_ip_ttl(rng, w):
    if not ip_present(w):
        return False
    w[22] = rng.choice([0, 1, 2, 255])
    return True


def b_ip_proto(rng, w):
    if not ip_present(w):
        return False
    w[23] = rng.choice([0, 1, 6, 17, 41, 43, 47, 50, 99, 143, 255])
    return True


def b_ip_src(rng, w):
    if not ip_present(w):
        return False
    w[26:30] = bytes(
        rng.choice(
            [
                [0, 0, 0, 0],
                [255, 255, 255, 255],
                [224, 0, 0, 5],
                [127, 0, 0, 1],
                [10, 88, 0, 2],
                [10, 88, 0, 255],
                [169, 254, 255, 255],
            ]
        )
    )
    return True


def b_ip_dst(rng, w):
    if not ip_present(w):
        return False
    w[30:34] = bytes(
        rng.choice(
            [
                [0, 0, 0, 0],
                [255, 255, 255, 255],
                [224, 0, 0, 5],
                [127, 0, 0, 1],
                [10, 88, 0, 255],
                [169, 254, 255, 255],
            ]
        )
    )
    return True


def b_tcp_sport(rng, w):
    loc = tcp_offsets(w)
    if loc is None:
        return False
    put16(w, loc[1], rng.choice([0, 65535, rng.randrange(1, 65535)]))
    return True


def b_tcp_dport(rng, w):
    loc = tcp_offsets(w)
    if loc is None:
        return False
    put16(w, loc[1] + 2, rng.choice([ECHO_PORT, 81, 0, 65535, rng.randrange(1, 65535)]))
    return True


def b_tcp_seq(rng, w):
    loc = tcp_offsets(w)
    if loc is None:
        return False
    seq = be32(w, loc[1] + 4)
    put32(
        w,
        loc[1] + 4,
        rng.choice(
            [
                0,
                1,
                0xFFFFFFFF,
                0xFFFFFFFE,
                seq + 0x7FFFFFFF,
                seq - 0x7FFFFFFF,
                seq + 1,
                seq - 1,
                seq + rng.randrange(1 << 20),
                rng.randrange(1 << 32),
            ]
        ),
    )
    return True


def b_tcp_ack(rng, w):
    loc = tcp_offsets(w)
    if loc is None:
        return False
    ack = be32(w, loc[1] + 8)
    put32(
        w,
        loc[1] + 8,
        rng.choice(
            [
                0,
                1,
                0xFFFFFFFF,
                0xFFFFFFFE,
                ack + 0x7FFFFFFF,
                ack - 0x7FFFFFFF,
                ack + 1,
                ack - 1,
                rng.randrange(1 << 32),
            ]
        ),
    )
    return True


TCP_FLAGS = [
    0x00,
    0x01,
    0x02,
    0x04,
    0x08,
    0x10,
    0x11,
    0x12,
    0x13,
    0x14,
    0x15,
    0x16,
    0x17,
    0x18,
    0x19,
    0x1A,
    0x1B,
    0x1C,
    0x1D,
    0x1E,
    0x1F,
    0x20,
    0x21,
    0x22,
    0x28,
    0x30,
    0x31,
    0x35,
    0x3A,
    0x3B,
    0x3E,
    0x3F,
]


def b_tcp_flags(rng, w):
    loc = tcp_offsets(w)
    if loc is None:
        return False
    w[loc[1] + 13] = rng.choice(TCP_FLAGS)
    return True


def b_tcp_reserved(rng, w):
    loc = tcp_offsets(w)
    if loc is None:
        return False
    w[loc[1] + 13] |= rng.choice([0x40, 0xC0])
    return True


def b_tcp_hlen(rng, w):
    loc = tcp_offsets(w)
    if loc is None:
        return False
    w[loc[1]] = (rng.choice([0, 1, 2, 3, 4, 6, 11, 12, 13, 14, 15]) << 4) | (
        w[loc[1]] & 0x0F
    )
    return True


def b_tcp_window(rng, w):
    loc = tcp_offsets(w)
    if loc is None:
        return False
    put16(w, loc[1] + 14, rng.choice([0, 1, 0xFFFF, rng.randrange(0x10000)]))
    return True


def b_tcp_urgent(rng, w):
    loc = tcp_offsets(w)
    if loc is None:
        return False
    w[loc[1] + 13] |= 0x20
    put16(w, loc[1] + 18, rng.choice([0, 1, 0xFFFF, rng.randrange(0x10000)]))
    return True


TCP_OPTIONS = [
    b"\x08\x06\x00\x00\x00\x64",  # timestamp with length 6, needs 10
    b"\x08\x14" + b"\x00" * 18,  # timestamp claiming length 20
    b"\x02\x03\x00\x00",  # MSS whose length field lies
    b"\x05\x05\x00\x0a",  # well-formed MPACCE
    b"\x04\x02\x12\x34",  # SACK kind with short length
    b"\x2b\x14" + b"\x11" * 18,  # kind 43 claiming length 20
    b"\xfc\x03\x01\x00",  # experimental kind
    b"\x01" * 16,  # NOP slide
    b"\x00" * 20,  # EOL slide
    b"\x01\x02\x03\x04\x05",  # odd tail
]


def b_tcp_options(rng, w):
    """Rebuild the option area from the pinned pool. The rewrite keeps
    the frame self-consistent: hlen, total length, and the payload
    tail all follow the new options."""
    loc = tcp_offsets(w)
    if loc is None:
        return False
    ihl, l4 = loc
    old_hlen = max((w[l4] >> 4) * 4, 20)
    end = min(14 + be16(w, 16), len(w))
    payload = w[l4 + old_hlen : end]
    opt = bytearray(rng.choice(TCP_OPTIONS))
    if rng.random() < 0.2:
        opt += bytes(rng.randrange(256) for _ in range(rng.choice([2, 4])))
    while len(opt) % 4 and rng.random() < 0.7:
        opt.append(rng.choice([0x00, 0x01]))
    opt = opt[:40]
    hlen = 20 + len(opt)
    new = bytearray(w[:l4]) + w[l4 : l4 + 20] + opt + payload
    new[l4] = (hlen // 4) << 4
    put16(new, 16, ihl + len(new) - 14)
    w[:] = new[:MAX_WIRE]
    return True


def b_tcp_payload(rng, w):
    """Replace the payload with random bytes of a new size and keep
    total length consistent."""
    loc = tcp_offsets(w)
    if loc is None:
        return False
    ihl, l4 = loc
    hlen = max((w[l4] >> 4) * 4, 20)
    head = w[: l4 + hlen]
    n = rng.choice([0, 1, 2, 7, 64, 1400, 1460, rng.randrange(0, 1461)])
    n = min(n, MAX_WIRE - len(head))
    if n < 0:
        return False
    new = bytearray(head) + bytes(rng.randrange(256) for _ in range(n))
    put16(new, 16, ihl + len(new) - 14)
    w[:] = new
    return True


def b_frag_first(rng, w):
    """Turn the segment into a first fragment: MF set, half the
    transport bytes carried, total length consistent."""
    loc = tcp_offsets(w)
    if loc is None:
        return False
    ihl, l4 = loc
    seg = w[l4 : min(14 + be16(w, 16), len(w))]
    if len(seg) < 28:
        return False
    keep = (len(seg) - 20) // 8 * 8  # fragment data stays a multiple of 8
    if keep <= 0:
        return False
    new = bytearray(w[:l4]) + seg[: 20 + keep]
    put16(new, 16, ihl + 20 + keep)
    put16(new, 20, 0x2000 | (be16(new, 20) & 0x1FFF))
    w[:] = new
    return True


def b_frag_nonfirst(rng, w):
    """Turn the segment into a non-first fragment: offset 8 bytes, MF
    clear, the first 20 transport bytes dropped, a bare 20-byte IPv4
    header in front of the remaining opaque bytes."""
    loc = tcp_offsets(w)
    if loc is None:
        return False
    body = w[loc[1] + 24 : min(14 + be16(w, 16), len(w))]
    if len(body) < 4:
        return False
    iph = bytearray(20)
    iph[0] = 0x45
    put16(iph, 2, 20 + len(body))
    put16(iph, 4, rng.randrange(0x10000))
    put16(iph, 6, 1)  # fragment offset 8 bytes, MF clear
    iph[8] = 64
    iph[9] = w[23]
    iph[12:16] = w[26:30]
    iph[16:20] = w[30:34]
    w[:] = (bytearray(w[:14]) + iph + body)[:MAX_WIRE]
    return True


def b_ipv6_hlim(rng, w):
    if not ipv6_present(w):
        return False
    w[21] = rng.choice([0, 1, 63, 64, 254, 255])
    return True


def b_ipv6_nh(rng, w):
    if not ipv6_present(w):
        return False
    w[20] = rng.choice([0, 6, 17, 43, 44, 58, 59, 60, 143, 255])
    return True


def b_ipv6_paylen(rng, w):
    if not ipv6_present(w):
        return False
    actual = len(w) - 54
    put16(
        w,
        18,
        rng.choice([0, 1, 8, 20, max(0, actual - 1), actual + 1, 65535]),
    )
    return True


def b_ipv6_exthdr(rng, w):
    if not ipv6_present(w) or (w[14] >> 4) != 6:
        return False
    orig_nh = w[20]
    kind = rng.choice(["hbh", "dstopts", "rh0", "frag"])
    if kind == "hbh":
        ext = bytearray([orig_nh, 0, 1, 4, 0, 0, 0, 0])
        new_nh = 0
    elif kind == "dstopts":
        opt_type = rng.choice([0x05, 0x45, 0x85, 0xC5])
        ext = bytearray([orig_nh, 0, opt_type, 2, 0, 0, 1, 0])
        new_nh = 60
    elif kind == "rh0":
        segleft = rng.choice([0, 1])
        ext = bytearray([orig_nh, 2, 0, segleft, 0, 0, 0, 0]) + bytes(16)
        new_nh = 43
    else:
        frag_off = rng.choice([0, 8, 0x1FFF])
        ext = bytearray(
            [orig_nh, 0, (frag_off >> 8) & 0xFF, frag_off & 0xFF, 0, 0, 0, 1]
        )
        new_nh = 44
    if len(w) + len(ext) > MAX_WIRE:
        return False
    new_body = ext + w[54:]
    new = bytearray(w[:54]) + new_body
    new[20] = new_nh
    put16(new, 18, len(new_body))
    w[:] = new
    return True


def b_ipv6_icmp_type(rng, w):
    loc6 = ipv6_l4_offsets(w)
    if loc6 is None:
        return False
    nh, l4, end = loc6
    if nh != 58 or end < l4 + 4:
        return False
    w[l4] = rng.choice([1, 2, 3, 4, 128, 129, 133, 134, 135, 136, 137, 255])
    w[l4 + 1] = rng.choice([0, 1, 2, 4])
    return True


def b_icmp_quote(rng, w):
    """Rewrite the frame as an ICMP error carrying a quoted TCP
    header. The quote names random tuples and sequences, the RFC 5927
    validation dimension. The branch repairs the outer ICMP checksum
    itself: repair() covers transports but not IPv4 ICMP."""
    if ip_present(w) and (w[14] >> 4) == 4 and len(w) >= 34:
        inner = bytearray(40)
        inner[0] = 0x45
        put16(inner, 2, 40)
        put16(inner, 4, rng.randrange(1 << 16))
        inner[8] = rng.choice([0, 1, 64, 255])
        inner[9] = 6
        src, dst = bytes(w[26:30]), bytes(w[30:34])
        if rng.random() < 0.5:
            src, dst = dst, src
        inner[12:16] = src
        inner[16:20] = dst
        put16(inner, 20, rng.randrange(1 << 16))
        put16(inner, 22, rng.randrange(1 << 16))
        put32(inner, 24, rng.randrange(1 << 32))
        body = bytearray(8 + 40)
        body[0] = 3
        body[1] = rng.choice([0, 1, 2, 3, 4, 15])
        put16(body, 6, rng.choice([0, 68, 576, 1280, 1400, 1500, 65535]))
        body[8:] = inner
        put16(body, 2, 0)
        put16(body, 2, ones_sum(bytes(body)))
        new = bytearray(w[:34])
        new[14] = 0x45
        put16(new, 16, 20 + len(body))
        put16(new, 18, 0)
        new[22] = 64
        new[23] = 1
        put16(new, 24, 0)
        new += body
        ip_cksum(new)
        w[:] = new[:MAX_WIRE]
        return True
    if ipv6_present(w) and (w[14] >> 4) == 6 and len(w) >= 54:
        inner = bytearray(48)
        inner[0] = 0x60
        put16(inner, 4, 8)
        inner[6] = 6
        inner[7] = rng.choice([0, 1, 64, 255])
        inner[8:24] = bytes(w[22:38])
        inner[24:40] = bytes(w[38:54])
        put16(inner, 40, rng.randrange(1 << 16))
        put16(inner, 42, rng.randrange(1 << 16))
        put32(inner, 44, rng.randrange(1 << 32))
        body = bytearray(8 + 48)
        body[0] = 2
        put32(body, 4, rng.choice([0, 68, 576, 1024, 1280, 1400, 1500, 0xFFFFFFFF]))
        body[8:] = inner
        put16(body, 2, 0)
        pseudo = bytes(w[22:54]) + len(body).to_bytes(4, "big") + bytes([0, 0, 0, 58])
        put16(body, 2, ones_sum(pseudo + bytes(body)))
        new = bytearray(w[:54])
        new[20] = 58
        put16(new, 18, len(body))
        new += body
        w[:] = new[:MAX_WIRE]
        return True
    return False


# Mutation branches, the second coverage dimension. Names are stable:
# reports and soak diffs key on them.
BRANCHES = [
    ("eth.type", b_eth_type),
    ("eth.dst", b_eth_dst),
    ("eth.trunc", b_eth_trunc),
    ("ip.version", b_ip_version),
    ("ip.ihl", b_ip_ihl),
    ("ip.totlen", b_ip_totlen),
    ("ip.id", b_ip_id),
    ("ip.flags", b_ip_flags),
    ("ip.frag", b_ip_frag),
    ("ip.ttl", b_ip_ttl),
    ("ip.proto", b_ip_proto),
    ("ip.src", b_ip_src),
    ("ip.dst", b_ip_dst),
    ("ipv6.hlim", b_ipv6_hlim),
    ("ipv6.nh", b_ipv6_nh),
    ("ipv6.paylen", b_ipv6_paylen),
    ("ipv6.exthdr", b_ipv6_exthdr),
    ("ipv6.icmp_type", b_ipv6_icmp_type),
    ("tcp.sport", b_tcp_sport),
    ("tcp.dport", b_tcp_dport),
    ("tcp.seq", b_tcp_seq),
    ("tcp.ack", b_tcp_ack),
    ("tcp.flags", b_tcp_flags),
    ("tcp.reserved", b_tcp_reserved),
    ("tcp.hlen", b_tcp_hlen),
    ("tcp.window", b_tcp_window),
    ("tcp.urgent", b_tcp_urgent),
    ("tcp.options", b_tcp_options),
    ("tcp.payload", b_tcp_payload),
    ("frag.first", b_frag_first),
    ("frag.nonfirst", b_frag_nonfirst),
    ("icmp.quote", b_icmp_quote),
]
BRANCH_NAMES = [name for name, _ in BRANCHES] + [
    "chk.repair",
    "chk.stale",
    "chk.corrupt",
]


def corrupt_last(rng, w):
    """Write wrong checksum values last, per the ticket rule. Returns
    the applied target names."""
    applied = []
    if ipv6_present(w) and (w[14] >> 4) == 6:
        loc6 = ipv6_l4_offsets(w)
        if loc6 is not None:
            nh, l4, end = loc6
            if nh == 6 and end >= l4 + 20:
                put16(w, l4 + 16, wrong(be16(w, l4 + 16)))
                applied.append("chk.tcp6")
            elif nh == 17 and end >= l4 + 8:
                put16(w, l4 + 6, wrong(be16(w, l4 + 6)))
                applied.append("chk.udp6")
            elif nh == 58 and end >= l4 + 4:
                put16(w, l4 + 2, wrong(be16(w, l4 + 2)))
                applied.append("chk.icmp6")
        return "+".join(applied) if applied else "chk.corrupt"
    if not ip_present(w) or (w[14] >> 4) != 4:
        return "chk.corrupt"
    ihl = (w[14] & 0xF) * 4
    if ihl < 20 or 14 + ihl > len(w):
        return "chk.corrupt"
    put16(w, 24, wrong(be16(w, 24)))
    applied.append("chk.ip")
    loc = tcp_offsets(w)
    end = 14 + be16(w, 16)
    if loc and not (be16(w, 20) & 0x1FFF) and end <= len(w):
        l4 = loc[1]
        if w[23] == 6 and end >= l4 + 20:
            put16(w, l4 + 16, wrong(be16(w, l4 + 16)))
            applied.append("chk.tcp")
        elif w[23] == 17 and end >= l4 + 8:
            put16(w, l4 + 6, wrong(be16(w, l4 + 6)))
            applied.append("chk.udp")
    return "+".join(applied)


def checksum_policy(rng, w, ops):
    """Last mutation step. repair keeps the frame otherwise intact;
    stale leaves the checksums the field edits produced; corrupt
    writes values that can never verify."""
    roll = rng.random()
    if roll < 0.65:
        repair(w)
        ops.append("chk.repair")
    elif roll < 0.85:
        ops.append("chk.stale")
    else:
        ops.append(corrupt_last(rng, w))


def mutate(rng, frame):
    """Apply one to four structural branch mutations, then the
    checksum policy. Returns (bytes, branch names applied)."""
    w = bytearray(frame)
    ops = []
    for _ in range(rng.randint(1, 4)):
        name, fn = BRANCHES[rng.randrange(len(BRANCHES))]
        try:
            applied = fn(rng, w)
        except (IndexError, ValueError):  # mutated header fell out of range
            applied = False
        if applied:
            ops.append(name)
    checksum_policy(rng, w, ops)
    w[:] = w[:MAX_WIRE]
    return bytes(w), ops


class Runner:
    """One tapnet runner child. The runner creates nktap0; the device
    goes up only after the ready file lands, matching the other
    suites."""

    def __init__(self, out, tag):
        self.out = out
        self.tag = tag
        self.proc = None
        self.log = None
        self.exit_status = None
        self.killed = False
        self.log_path = os.path.join(out, tag + ".runner.log")

    def start(self):
        ready = os.path.join(self.out, self.tag + ".ready")
        try:
            os.remove(ready)
        except FileNotFoundError:
            pass
        self.log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [
                RUNNER,
                "--device",
                DEV,
                "--ip",
                STACK_IP,
                "--netmask",
                "255.255.255.0",
                "--mac",
                STACK_MAC,
                "--gw",
                PEER_IP,
                "--ipv6",
                STACK_IP6,
                "--gw6",
                PEER_IP6,
                "--speed",
                "10",
                "--ready",
                ready,
                "--trace",
                os.path.join(self.out, self.tag + ".frames.jsonl"),
            ],
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 10.0
        while not os.path.exists(ready):
            if self.proc.poll() is not None:
                raise RuntimeError("runner exited before it became ready")
            if time.monotonic() > deadline:
                raise RuntimeError("runner did not become ready")
            time.sleep(0.1)
        subprocess.run(["ip", "link", "set", DEV, "up"], check=True)
        return self

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def exit_code(self):
        if self.proc is not None:
            return self.proc.poll()
        return self.exit_status

    def stop(self):
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.kill()
            self.killed = True
        self.exit_status = self.proc.wait()
        self.proc = None
        if self.log is not None:
            self.log.close()
            self.log = None


class Net:
    """AF_PACKET inject plus a recorder thread. Every frame, sent or
    observed, lands in the ring, so an incident dump holds the last
    RING_CAP frames."""

    def __init__(self, ring):
        with open("/sys/class/net/" + DEV + "/address") as fh:
            self.my_mac = fh.read().strip()
        self.tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        self.tx.bind((DEV, 0))
        self.rx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        self.rx.bind((DEV, 0))
        self.rx.settimeout(0.5)
        self.ring = ring
        self.captured = []
        self.alive = True
        self.refused = 0
        self.thread = threading.Thread(target=self._record, daemon=True)
        self.thread.start()

    def _record(self):
        while self.alive:
            try:
                data = self.rx.recvfrom(65536)[0]
            except socket.timeout:
                continue
            except OSError:
                break
            self.captured.append(bytes(data))
            self.ring.append(["rx", "wire", bytes(data), time.time()])

    def stop(self):
        self.alive = False
        for sock in (self.rx, self.tx):
            try:
                sock.close()
            except OSError:
                pass
        self.thread.join(timeout=2)

    def send(self, raw, note):
        raw = bytes(raw[:MAX_WIRE])
        try:
            self.tx.send(raw)
        except OSError:  # oversized or refused frames never reach the wire
            self.refused += 1
            return False
        self.ring.append(["tx", note, raw, time.time()])
        return True

    def build(self, l4, src_ip=PEER_IP, dst_mac=STACK_MAC):
        frame = (
            Ether(dst=dst_mac, src=self.my_mac, type=0x800)
            / IP(src=src_ip, dst=STACK_IP)
            / l4
        )
        return self.send(bytes(frame), "clean")

    def build6(self, l4, src_ip=PEER_IP6, dst_ip=STACK_IP6, dst_mac=STACK_MAC, hlim=64):
        frame = (
            Ether(dst=dst_mac, src=self.my_mac, type=0x86DD)
            / IPv6(src=src_ip, dst=dst_ip, hlim=hlim)
            / l4
        )
        return self.send(bytes(frame), "clean6")

    def mark(self):
        return len(self.captured)

    def since(self, mark):
        return list(self.captured[mark:])

    @staticmethod
    def is_stack(raw):
        try:
            pkt = Ether(raw)
        except Exception:  # noqa: BLE001
            return False
        if IP in pkt and pkt[IP].src == STACK_IP:
            return True
        if IPv6 in pkt and pkt[IPv6].src == STACK_IP6:
            return True
        return False

    def wait_stack(self, pred, timeout):
        """First stack-IP frame matching pred within the window, or
        None."""
        base = len(self.captured)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            frames = self.captured
            while base < len(frames):
                raw = frames[base]
                base += 1
                if self.is_stack(raw) and pred(raw):
                    return raw
            time.sleep(0.05)
        return None


class ProbeFail(Exception):
    """A live runner that stops answering the clean session path."""


def prime_ndp6(net):
    """Prime NetKraft's NDP cache with a valid NS containing SLLAO."""
    raw = socket.inet_pton(socket.AF_INET6, STACK_IP6)
    sn = socket.inet_ntop(
        socket.AF_INET6, b"\xff\x02" + b"\x00" * 9 + b"\x01\xff" + raw[13:16]
    )
    sn_raw = socket.inet_pton(socket.AF_INET6, sn)
    sn_mac = "33:33:" + ":".join(f"{b:02x}" for b in sn_raw[12:16])
    ns = (
        Ether(dst=sn_mac, src=net.my_mac, type=0x86DD)
        / IPv6(src=PEER_IP6, dst=sn, hlim=255)
        / ICMPv6ND_NS(tgt=STACK_IP6)
        / ICMPv6NDOptSrcLLAddr(lladdr=net.my_mac)
    )
    net.send(bytes(ns), "ndp6-prime")
    time.sleep(SETTLE)


def liveness_probe(net, sport):
    """One clean IPv4 TCP echo round-trip with teardown plus an ICMPv6
    echo check."""
    syn = TCP(sport=sport, dport=ECHO_PORT, flags="S", seq=SYN_SEQ)
    if net.build(syn) is False:
        raise ProbeFail("probe SYN never reached the wire")
    want_synack = lambda r: (lambda t: t is not None and (int(t.flags) & 0x12) == 0x12)(
        tcp_of(r)
    )
    synack = net.wait_stack(want_synack, PROBE_WAIT)
    if synack is None:
        net.build(syn)  # one retry: the first SYN can race runner startup
        synack = net.wait_stack(want_synack, PROBE_WAIT)
    if synack is None:
        raise ProbeFail("no SYN,ACK for probe SYN on port " + str(sport))
    iss = int(tcp_of(synack).seq)
    ack_n = (iss + 1) & 0xFFFFFFFF  # a 0xFFFFFFFF ISN must not overflow
    net.build(TCP(sport=sport, dport=ECHO_PORT, flags="A", seq=SYN_SEQ + 1, ack=ack_n))
    time.sleep(0.2)  # one loop for the service accept, per the scapy suite
    payload = b"probe-alive"
    net.build(
        TCP(sport=sport, dport=ECHO_PORT, flags="PA", seq=SYN_SEQ + 1, ack=ack_n)
        / Raw(load=payload)
    )
    want_echo = lambda r: (lambda t: t is not None and payload in bytes(t.payload))(
        tcp_of(r)
    )
    if net.wait_stack(want_echo, PROBE_WAIT) is None:
        raise ProbeFail("no echo for probe data on port " + str(sport))
    net.build(
        TCP(
            sport=sport,
            dport=ECHO_PORT,
            flags="RA",
            seq=SYN_SEQ + 1 + len(payload),
            ack=ack_n,
        )
    )
    # ICMPv6 Echo liveness check.
    echo6_seq = sport & 0xFFFF
    net.build6(ICMPv6EchoRequest(id=0x5555, seq=echo6_seq, data=b"v6ok"))

    def want_echo6(r):
        try:
            pkt = Ether(r)
            return (
                ICMPv6EchoReply in pkt
                and pkt[ICMPv6EchoReply].id == 0x5555
                and pkt[ICMPv6EchoReply].seq == echo6_seq
            )
        except Exception:  # noqa: BLE001
            return False

    if net.wait_stack(want_echo6, PROBE_WAIT) is None:
        raise ProbeFail("no ICMPv6 EchoReply for probe seq " + str(echo6_seq))


def scrub(net, syn_raw, synack_raw):
    """Edge RST that frees a half-open child the runner opened for a
    fuzzer IPv4 or IPv6 SYN."""
    try:
        syn, sa = Ether(syn_raw), Ether(synack_raw)
        if IPv6 in syn and IPv6 in sa:
            rst = (
                Ether(dst=STACK_MAC, src=net.my_mac, type=0x86DD)
                / IPv6(src=syn[IPv6].src, dst=STACK_IP6)
                / TCP(
                    sport=syn[TCP].sport,
                    dport=syn[TCP].dport,
                    flags="RA",
                    seq=(int(syn[TCP].seq) + 1) & 0xFFFFFFFF,
                    ack=(int(sa[TCP].seq) + 1) & 0xFFFFFFFF,
                )
            )
        else:
            rst = (
                Ether(dst=STACK_MAC, src=net.my_mac, type=0x800)
                / IP(src=syn[IP].src, dst=STACK_IP)
                / TCP(
                    sport=syn[TCP].sport,
                    dport=syn[TCP].dport,
                    flags="RA",
                    seq=(int(syn[TCP].seq) + 1) & 0xFFFFFFFF,
                    ack=(int(sa[TCP].seq) + 1) & 0xFFFFFFFF,
                )
            )
        raw = bytes(rst)  # scapy builds here: bad values surface now
    except Exception:  # noqa: BLE001 - odd pair: nothing to scrub
        return False
    return net.send(raw, "scrub")


def corpus_from_pkt():
    """Frames from the in-tree .pkt replay traces: every 'ingest' and
    'out' line carries one hex Ethernet frame."""
    seeds, seen = [], set()
    for name in sorted(os.listdir(PKT_DIR)):
        if not name.endswith(".pkt"):
            continue
        with open(os.path.join(PKT_DIR, name)) as fh:
            for line in fh:
                tok = line.split()
                hexs = None
                if tok and tok[0] == "ingest" and len(tok) >= 2:
                    hexs = tok[-1]
                elif tok and tok[0] == "out" and len(tok) == 2:
                    hexs = tok[1]
                if not hexs or len(hexs) % 2 or len(hexs) < 28:
                    continue
                try:
                    raw = bytes.fromhex(hexs)
                except ValueError:
                    continue
                key = hexs.lower()
                if key in seen:
                    continue
                seen.add(key)
                seeds.append((raw, "pkt/" + name))
    return seeds


def scapy_phase(net, seeds, seen):
    """Record a live clean session and the known hostile classes. The
    recorder sees both directions, so these become corpus seeds."""

    def remember(label, mark):
        for raw in net.since(mark):
            if len(raw) < 28:
                continue
            key = raw.hex()
            if key in seen:
                continue
            seen.add(key)
            seeds.append((raw, label))

    mark = net.mark()
    arp = Ether(dst="ff:ff:ff:ff:ff:ff", src=net.my_mac, type=0x0806) / ARP(
        op=1, hwsrc=net.my_mac, psrc=PEER_IP, hwdst=STACK_MAC, pdst=STACK_IP
    )
    net.send(bytes(arp), "seed-arp")
    time.sleep(SETTLE)
    remember("scapy/arp", mark)

    mark = net.mark()
    prime_ndp6(net)
    raw6 = socket.inet_pton(socket.AF_INET6, STACK_IP6)
    sn6 = socket.inet_ntop(
        socket.AF_INET6, b"\xff\x02" + b"\x00" * 9 + b"\x01\xff" + raw6[13:16]
    )
    bad_ns = (
        Ether(dst=STACK_MAC, src=net.my_mac, type=0x86DD)
        / IPv6(src=PEER_IP6, dst=sn6, hlim=64)
        / ICMPv6ND_NS(tgt=STACK_IP6)
        / ICMPv6NDOptSrcLLAddr(lladdr=net.my_mac)
    )
    net.send(bytes(bad_ns), "seed-ndp6-badhlim")
    time.sleep(SETTLE)
    remember("scapy/ndp6", mark)

    mark = net.mark()
    net.build6(ICMPv6EchoRequest(id=0x4444, seq=1, data=b"seed6"))
    time.sleep(SETTLE)
    remember("scapy/icmpv6", mark)

    mark = net.mark()
    liveness_probe(net, PROBE_TOP)  # IPv4 session + ICMPv6 echo
    remember("scapy/session", mark)

    mark = net.mark()
    net.build6(TCP(sport=50141, dport=ECHO_PORT, flags="S", seq=SYN_SEQ))
    sa6 = net.wait_stack(
        lambda r: (lambda t: t is not None and (int(t.flags) & 0x12) == 0x12)(
            tcp_of(r)
        ),
        PROBE_WAIT,
    )
    if sa6 is not None:
        iss6 = int(tcp_of(sa6).seq)
        ack6 = (iss6 + 1) & 0xFFFFFFFF
        net.build6(
            TCP(sport=50141, dport=ECHO_PORT, flags="A", seq=SYN_SEQ + 1, ack=ack6)
        )
        time.sleep(0.15)
        net.build6(
            TCP(sport=50141, dport=ECHO_PORT, flags="PA", seq=SYN_SEQ + 1, ack=ack6)
            / Raw(load=b"seed-v6")
        )
        time.sleep(SETTLE)
        net.build6(
            TCP(sport=50141, dport=ECHO_PORT, flags="RA", seq=SYN_SEQ + 8, ack=ack6)
        )
    remember("scapy/session6", mark)

    mark = net.mark()
    net.build(TCP(sport=50041, dport=81, flags="S", seq=SYN_SEQ))  # closed port
    net.build(TCP(sport=50042, dport=ECHO_PORT, flags="A", seq=7, ack=7))  # listener
    time.sleep(SETTLE)
    remember("scapy/rst", mark)

    mark = net.mark()
    bad = (
        Ether(dst=STACK_MAC, src=net.my_mac, type=0x800)
        / IP(src=PEER_IP, dst=STACK_IP, chksum=0xBAD1)
        / TCP(sport=50043, dport=ECHO_PORT, flags="S", seq=SYN_SEQ)
    )
    net.send(bytes(bad), "seed-badchk")
    net.build(TCP(sport=50044, dport=ECHO_PORT, flags="SF", seq=SYN_SEQ))
    time.sleep(SETTLE)
    remember("scapy/hostile", mark)

    mark = net.mark()
    net.build6(
        IPv6ExtHdrRouting(type=0, segleft=1, addresses=[PEER_IP6])
        / ICMPv6EchoRequest(id=1, seq=1, data=b"rh0")
    )
    icmp_opt = bytes(
        IPv6(src=PEER_IP6, dst=STACK_IP6) / ICMPv6EchoRequest(id=1, seq=2, data=b"opt")
    )[40:]
    dstopts_pkt = (
        Ether(dst=STACK_MAC, src=net.my_mac, type=0x86DD)
        / IPv6(
            src=PEER_IP6,
            dst=STACK_IP6,
            nh=60,
            plen=8 + len(icmp_opt),
            hlim=64,
        )
        / Raw(bytes([58, 0, 0xC5, 2, 0, 0, 1, 0]) + icmp_opt)
    )
    net.send(bytes(dstopts_pkt), "seed-dstopts6")
    net.build6(ICMPv6EchoRequest(id=1, seq=3, cksum=0xBEEF, data=b"bad"))
    net.build6(UDP(sport=5353, dport=ECHO_PORT, chksum=0) / Raw(b"u0"))
    net.build6(TCP(sport=50144, dport=ECHO_PORT, flags="SF", seq=SYN_SEQ))
    time.sleep(SETTLE)
    remember("scapy/hostile6", mark)
    return None


def packetdrill_phase(net):
    """Captures taken while two pinned packetdrill scripts run against
    the live runner, the kernel-relay topology from the packetdrill
    suite. Script exit codes are logged, not asserted: this phase
    only harvests frames."""
    seeds, seen, notes = [], set(), []
    subprocess.run(
        ["ip", "addr", "add", PEER_IP + "/24", "dev", DEV], capture_output=True
    )
    subprocess.run(["arping", "-q", "-c1", "-I", DEV, STACK_IP], capture_output=True)
    try:
        for name in ["handshake_options", "close_passive"]:
            mark = net.mark()
            cmd = [
                "timeout",
                "60",
                "packetdrill",
                "--is_anyip",
                "--local_ip=" + STACK_IP,
                "--remote_ip=" + PKTD_REMOTE,
                "--bind_port=7",
                "--connect_port=7",
                "--tolerance_usecs=25000",
                PKTD_DIR + "/scripts/" + name + ".pkt",
            ]
            rc = subprocess.run(cmd, capture_output=True).returncode
            notes.append(name + ":rc" + str(rc))
            time.sleep(SETTLE)
            for raw in net.since(mark):
                key = raw.hex()
                if len(raw) >= 28 and key not in seen:
                    seen.add(key)
                    seeds.append((raw, "packetdrill/" + name))
    finally:
        subprocess.run(
            ["ip", "addr", "del", PEER_IP + "/24", "dev", DEV], capture_output=True
        )
    return seeds, seen, notes


def load_pinned_scenarios():
    """Pinned mediator scenarios under scenarios/. Each is a fixed
    frame sequence with one expected outcome, replayed as preflight on
    every fuzz session. Fixed defects land here after triage."""
    out = []
    if not os.path.isdir(SCENARIO_DIR):
        return out
    for name in sorted(os.listdir(SCENARIO_DIR)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(SCENARIO_DIR, name)) as fh:
            sc = json.load(fh)
        sc["file"] = name
        out.append(sc)
    return out


def preflight(net, scenarios):
    """Replay every pinned scenario: its frames must draw the named
    outcome, then the clean session path must still work."""
    failed = []
    for sc in scenarios:
        mark = net.mark()
        for hexs in sc["frames"]:
            net.send(bytes.fromhex(hexs), "scenario/" + sc["file"])
        time.sleep(1.4)
        got = [r for r in net.since(mark) if Net.is_stack(r)]
        if sc.get("expect") == "silence" and got:
            failed.append(
                sc["file"]
                + ": want silence, got "
                + "; ".join(describe(r) for r in got)
            )
    if scenarios:
        try:
            liveness_probe(net, PROBE_BASE - 1)
        except ProbeFail as why:
            failed.append("preflight listener dead: " + str(why))
    return failed


class Incident(Exception):
    """A hang, a crash, or a preflight regression that stops the loop."""

    def __init__(self, kind, detail):
        super().__init__(detail)
        self.kind = kind


def dump_pcap(path, raws):
    pkts = []
    for raw in raws:
        try:
            pkts.append(Ether(raw))
        except Exception:  # noqa: BLE001 - undecodable bytes still land
            pkts.append(Raw(load=raw))
    wrpcap(path, pkts)


def dump_incident(net, runner, out, n, incident, stats, cov, args):
    """Save the frame ring, the runner log, and a replay recipe. The
    ring holds the last RING_CAP frames of the session, sent and
    observed, base64-tagged by direction."""
    base = os.path.join(out, "crash-" + str(n))
    with open(base + ".jsonl", "w") as fh:
        for seq, entry in enumerate(net.ring):
            d, note, raw, tstamp = entry
            fh.write(
                json.dumps(
                    {
                        "seq": seq,
                        "t": round(tstamp, 3),
                        "dir": d,
                        "note": note,
                        "frame": base64.b64encode(raw).decode(),
                    }
                )
                + "\n"
            )
    dump_pcap(base + ".pcap", [e[2] for e in net.ring if e[0] == "rx"])
    meta = {
        "kind": incident.kind,
        "detail": str(incident),
        "runner_exit": ("killed-by-watchdog" if runner.killed else runner.exit_code()),
        "seed": args.seed,
        "budget_s": args.secs,
        "elapsed_s": round(time.time() - stats["t0"], 1),
        "frames_injected": stats["injected"],
        "reproduce": (
            "bash tests/conformance/run.sh python3 "
            "/netkraft/tests/conformance/suites/fuzz/fuzz.py "
            "--replay /artifacts/fuzz/crash-" + str(n) + ".jsonl"
        ),
        "coverage_states": dict(cov["states"]),
        "coverage_branches": dict(cov["branches"]),
    }
    with open(base + ".meta.json", "w") as fh:
        json.dump(meta, fh, indent=2)
    try:
        with open(runner.log_path, "rb") as src:
            with open(base + ".runner.log", "wb") as dst:
                dst.write(src.read())
    except OSError:
        pass
    return base


def coverage_text(cov):
    lines = []
    lines.append("coverage by TCP state (injected frames per targeted state):")
    for name in ALL_STATES:
        lines.append("  " + name.ljust(14) + str(cov["states"].get(name, 0)))
    extra = sorted(set(cov["states"]) - set(ALL_STATES))
    for name in extra:
        lines.append("  " + name.ljust(14) + str(cov["states"][name]))
    lines.append("coverage by mutation branch (applications per branch):")
    for name in BRANCH_NAMES:
        lines.append("  " + name.ljust(14) + str(cov["branches"].get(name, 0)))
    lines.append(
        "  exercised "
        + str(len(set(cov["branches"]) & set(BRANCH_NAMES)))
        + "/"
        + str(len(BRANCH_NAMES))
        + " structural+checksum branches"
    )
    return lines


def coverage_json(cov, stats, args):
    return {
        "seed": args.seed,
        "elapsed_s": round(time.time() - stats["t0"], 1),
        "injected": stats["injected"],
        "states": dict(cov["states"]),
        "branches": dict(cov["branches"]),
        "origins": dict(cov["origins"]),
        "combos_top": dict(cov["combos"].most_common(200)),
    }


def report_text(args, stats, cov, corpus_n, outcome, detail):
    L = [
        "NetKraft frame mutation fuzz report (ticket f399c309c6)",
        "started_utc=" + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stats["t0"])),
        "budget_s="
        + str(args.secs)
        + " seed="
        + str(args.seed)
        + " elapsed_s="
        + str(round(time.time() - stats["t0"], 1)),
        "corpus="
        + str(corpus_n)
        + " frames-injected="
        + str(stats["injected"])
        + " probes="
        + str(stats["probes"])
        + " scrubs="
        + str(stats["scrubs"])
        + " send-refused="
        + str(stats["send_refused"]),
        "packetdrill-capture: " + (", ".join(stats["notes"]) or "skipped"),
    ]
    if stats["preflight_failed"]:
        L.append("preflight failures:")
        L.extend("  " + line for line in stats["preflight_failed"])
    L.extend(coverage_text(cov))
    if outcome == "pass":
        L.append("FUZZ PASS (no open crash)")
    else:
        L.append("FUZZ FAIL: " + detail)
    return "\n".join(L) + "\n"


def write_report(out, text):
    with open(os.path.join(out, "report.txt"), "w") as fh:
        fh.write(text)
    print(text, end="")


def session(args):
    """One fuzz session on one runner. Returns the process exit code:
    0 on a clean budget, 1 on an incident, 2 on fuzzer trouble."""
    out = args.out
    os.makedirs(out, exist_ok=True)
    rng = random.Random(args.seed)
    t0 = time.time()
    deadline = time.monotonic() + args.secs
    stats = {
        "t0": t0,
        "injected": 0,
        "probes": 0,
        "scrubs": 0,
        "send_refused": 0,
        "notes": [],
        "preflight_failed": [],
    }
    cov = {
        "states": Counter(),
        "branches": Counter(),
        "combos": Counter(),
        "origins": Counter(),
    }
    ring = deque(maxlen=RING_CAP)
    runner = Runner(out, "session")
    net = None
    incident = None
    corpus = []
    crash_base = None
    try:
        runner.start()
        net = Net(ring)
        prime_ndp6(net)

        stats["preflight_failed"] = preflight(net, load_pinned_scenarios())
        if stats["preflight_failed"]:
            incident = Incident("preflight", "; ".join(stats["preflight_failed"]))

        seeds, seen = [], set()
        if incident is None:
            try:
                scapy_phase(net, seeds, seen)
            except ProbeFail as why:
                incident = Incident("startup", str(why))
        if incident is None:
            pd_seeds, _, stats["notes"] = packetdrill_phase(net)
            for raw, origin in pd_seeds:
                key = raw.hex()
                if key not in seen:
                    seen.add(key)
                    seeds.append((raw, origin))
        for raw, origin in corpus_from_pkt():
            key = raw.hex()
            if key not in seen:
                seen.add(key)
                seeds.append((raw, origin))
        corpus = [(r, o) for r, o in seeds if len(r) >= 14]
        if incident is None and len(corpus) < 50:
            incident = Incident("corpus", "corpus too small: " + str(len(corpus)))

        syn_map = OrderedDict()
        last_probe_n = 0
        last_probe_t = time.monotonic()
        last_print = time.monotonic()
        while incident is None and time.monotonic() < deadline:
            if not runner.alive():
                incident = Incident(
                    "crash", "runner exited with code " + str(runner.exit_code())
                )
                break
            raw, origin = corpus[rng.randrange(len(corpus))]
            mutated, ops = mutate(rng, raw)
            state = label_state(mutated)
            note = origin + " [" + "+".join(ops) + "]"
            t = tcp_of(mutated)
            if t is not None:
                flags = int(t.flags)
                w_mut = bytearray(mutated)
                sport_off = None
                if flags & 0x02 and not flags & 0x10:
                    loc4 = tcp_offsets(w_mut)
                    if loc4 is not None:
                        sport_off = loc4[1]
                    else:
                        loc6 = ipv6_l4_offsets(w_mut)
                        if (
                            loc6 is not None
                            and loc6[0] == 6
                            and loc6[2] >= loc6[1] + 20
                        ):
                            sport_off = loc6[1]
                if sport_off is not None:
                    # Fresh source port per SYN, so half-open children
                    # from the fuzz never collide. The SYN is kept for
                    # the scrub that frees its slot again.
                    sport = POOL_BASE + (stats["injected"] % (POOL_TOP - POOL_BASE))
                    put16(w_mut, sport_off, sport)
                    repair(w_mut)
                    mutated = bytes(w_mut)
                    note += " synpool" + str(sport)
                    syn_map[(sport, int(t.dport))] = mutated
                    while len(syn_map) > 256:
                        syn_map.popitem(last=False)
            mark = net.mark()
            if net.send(mutated, note):
                stats["injected"] += 1
                cov["states"][state] += 1
                cov["origins"][origin.split("/")[0]] += 1
                for op in ops:
                    cov["branches"][op] += 1
                    cov["combos"][state + "|" + op] += 1
            time.sleep(0.02 + rng.random() * 0.03)
            for r in net.since(mark):
                t2 = tcp_of(r)
                if t2 is None or not Net.is_stack(r):
                    continue
                if (int(t2.flags) & 0x12) == 0x12:
                    syn = syn_map.pop((int(t2.dport), int(t2.sport)), None)
                    if syn is not None and scrub(net, syn, r):
                        stats["scrubs"] += 1
            if (
                stats["injected"] - last_probe_n >= PROBE_EVERY
                or time.monotonic() - last_probe_t >= PROBE_GAP
            ):
                port = PROBE_BASE + (stats["probes"] % (PROBE_TOP - PROBE_BASE))
                try:
                    liveness_probe(net, port)
                except ProbeFail as why:
                    kind = "crash" if not runner.alive() else "hang"
                    incident = Incident(kind, str(why))
                stats["probes"] += 1
                last_probe_n = stats["injected"]
                last_probe_t = time.monotonic()
            if time.monotonic() - last_print >= 30.0:
                last_print = time.monotonic()
                print(
                    "fuzz: t="
                    + str(int(time.time() - t0))
                    + "s injected="
                    + str(stats["injected"])
                    + " probes="
                    + str(stats["probes"])
                    + " scrubs="
                    + str(stats["scrubs"])
                    + " refused="
                    + str(net.refused)
                    + " states="
                    + str(len(cov["states"]))
                    + " branches="
                    + str(len(cov["branches"])),
                    flush=True,
                )
    except SystemExit:
        raise
    except Exception as why:  # noqa: BLE001 - fuzzer trouble
        import traceback

        if net is not None:
            stats["send_refused"] = net.refused
        write_report(
            out,
            report_text(
                args,
                stats,
                cov,
                len(corpus),
                "fail",
                "fuzzer error "
                + type(why).__name__
                + ": "
                + str(why)
                + "\n"
                + traceback.format_exc(),
            ),
        )
        return 2
    finally:
        if net is not None:
            net.stop()
        runner.stop()

    if net is not None:
        stats["send_refused"] = net.refused
    if incident is not None:
        crash_base = dump_incident(net, runner, out, 1, incident, stats, cov, args)
        write_report(
            out,
            report_text(
                args,
                stats,
                cov,
                len(corpus),
                "fail",
                incident.kind
                + ": "
                + str(incident)
                + " (saved "
                + os.path.basename(crash_base)
                + ".*)",
            ),
        )
        return 1
    with open(os.path.join(out, "coverage.json"), "w") as fh:
        json.dump(coverage_json(cov, stats, args), fh, indent=2)
    write_report(out, report_text(args, stats, cov, len(corpus), "pass", ""))
    return 0


def replay(args):
    """Re-send the frames of a saved crash ring against a fresh
    runner. Exit 0 when the runner survives the sequence and a final
    clean probe; 1 when the incident repeats."""
    entries = []
    with open(args.replay) as fh:
        for line in fh:
            entries.append(json.loads(line))
    out = args.out
    os.makedirs(out, exist_ok=True)
    ring = deque(maxlen=RING_CAP)
    runner = Runner(out, "replay")
    net = None
    problem = None
    try:
        runner.start()
        net = Net(ring)
        for entry in entries:
            if entry.get("dir") != "tx":
                continue
            if not net.send(
                base64.b64decode(entry["frame"]), "replay " + str(entry.get("note", ""))
            ):
                continue
            time.sleep(0.03)
            if not runner.alive():
                problem = (
                    "runner exited at replay entry "
                    + str(entry.get("seq"))
                    + " code "
                    + str(runner.exit_code())
                )
                break
        if problem is None:
            prime_ndp6(net)
            try:
                liveness_probe(net, PROBE_BASE + 1)
            except ProbeFail as why:
                problem = "runner alive but the clean probe failed: " + str(why)
    finally:
        if net is not None:
            dump_pcap(os.path.join(out, "replay.pcap"), list(net.captured))
            net.stop()
        runner.stop()
    verdict = (
        "FUZZ REPLAY PASS: the saved sequence did not repeat the incident"
        if problem is None
        else "FUZZ REPLAY FAIL: " + problem
    )
    with open(os.path.join(out, "replay-report.txt"), "w") as fh:
        fh.write(verdict + "\n")
    print(verdict)
    return 0 if problem is None else 1


def main(argv):
    ap = argparse.ArgumentParser(
        description="NetKraft frame mutation fuzzer (ticket f399c309c6)"
    )
    ap.add_argument("--secs", type=int, default=int(os.environ.get("FUZZ_SECS", "600")))
    ap.add_argument("--seed", type=int, default=int(os.environ.get("FUZZ_SEED", "1")))
    ap.add_argument("--out", default="/artifacts/fuzz")
    ap.add_argument(
        "--replay",
        default=None,
        help="re-send the frames of a saved crash-*.jsonl ring",
    )
    args = ap.parse_args(argv[1:])

    def on_term(signum, frame):
        raise SystemExit(143)

    signal.signal(signal.SIGTERM, on_term)
    if args.replay:
        return replay(args)
    return session(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
