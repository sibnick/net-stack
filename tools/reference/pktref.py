#!/usr/bin/env python3
"""Independent wire-frame reference for the NetKraft packet replay corpus.

Ticket 5ecd91629c. This is the packet-level sibling of lemref.py and it
keeps the same derivation-independence rule: the expected bytes in every
committed trace under tests/packets come from this program, never from
running the D code. The tool derives each frame from the RFCs, one
hand-written translation:

  RFC 793  TCP: SYN and FIN occupy one sequence number (page 22);
                SYN answers SYN,ACK; SYN,ACK acknowledging our SYN is
                answered by an ACK; in-window data advances rcv_nxt and
                draws an ACK; FIN draws an ACK plus EOF; RST drops the
                connection; segments that match no connection draw a
                RST whose fields answer the sender: an ACK-bearing
                input gets <SEQ=SEG.ACK><CTL=RST>, every other input
                gets <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>, with
                SEG.LEN counting payload, SYN, and FIN (Section 3.4
                and the RFC 9293 Section 3.10.7.1 restatement; "do not
                respond to a reset with a reset" still holds).
  RFC 768  UDP: 8-byte header; checksum over the IPv4 pseudo-header,
                transmitted as 0xFFFF when the computed value is zero.
                A zero checksum field means "not computed" and is legal.
  RFC 792  ICMP Destination Unreachable type 3 code 3: quote the
                original internet header plus its first 64 bits.
  RFC 1122 Port errors answer unicast datagrams to a local address only.
  RFC 1071 The Internet checksum, padded right at an odd length.
  RFC 6335 Private-use ports 49152..65535 for ephemeral binds.
  RFC 6298 RTO clock: a new acknowledgement restarts the retransmit
               timer; a full acknowledgement stops it. The shim keeps
               the backoff shift between restarts.
  BSD timers  the shim retransmits through the pinned Netsem backoff
               lists (startRexmtTimer, TCPTV_REXMTMAX cap), probes a
               zero window at POSIX_PERSIST_BASE_MS doubling up to
               POSIX_PERSIST_MAX_MS, and keeps an idle connection alive
               with POSIX_KEEP_INTVL_MS probes, dropping it after
               POSIX_KEEP_PROBES_MAX unanswered ones. Retry shifts past
               TCP_MAXRXTSHIFT close the connection with a timeout
               (timer_tt_rexmtsyn_1).

The implementation under test is the BSD sequencer in
src/netkraft/posix/socket.d. It is not the Netsem model: the pinned Lem
carries no executable output-segment rule, so wire bytes cannot come
from model trace replay. This tool pins every implementation constant it
depends on with a source assertion below, exactly as lemref.py pins the
Lem text. A drift in any constant refuses to run until the assertions
and the traces are re-derived.

Pinned constants (source -> meaning):
  posix/socket.d      iss counter base 1000 and step 1000; TCP ephemeral
                      base 49152; TX and RX rings 2048; MSS 1460; MSS
                      option bytes 02 04 on SYN-bearing segments; window
                      field = RX ring free bytes; the dead-port and
                      listener-arm RST answer fields come from
                      rstAnswerFields: an ACK input gets seq = the
                      peer ACK field with the bare RST flag, every
                      other input gets seq 0, the RST|ACK flags, and
                      ack = input seq + payload + SYN + FIN (ticket
                      a88e963834).
  net/ipv4/dispatch.d  ip id counter starts at 1 and steps by 1 per
                      emitted IPv4 frame; DF set on routed sends; TTL 64.
  net/udp/endpoint.d  UDP ephemeral base 49152.
  net/wire/checksum.d  a UDP zero checksum maps to 0xFFFF.
  net/ipv4/icmp.d     error quote length = original IHL + 8 bytes.
  net/wire/headers.d  flag and protocol byte values, header lengths.
  net/tcp/tcb.d       RTO base TCPTV_RTOBASE 3 s (model seed), RFC 6298
                      initial RTO 1 s for unmeasured srtt (timer path,
                      ticket 8da92f8137), floor TCPTV_MIN 1 s,
                      exponential BSD backoff lists, TCPTV_REXMTMAX 64 s,
                      TCP_MAXRXTSHIFT 12.
  posix/socket.d timers  shim RttInf pins TCPTV_RTOBASE/TCPTV_MIN;
                      persist base 6000 ms doubling to the 64 s cap;
                      keep-alive idle and interval 75000 ms, 8 probes
                      max; a full ack stops the RTO timer, a partial
                      ack restarts it at the current shift.

Emitted format (the D reader in tests/netkraft/packet_replay.d):
  host <ip> <netmask> <gw> <mac>    interface setup, once before steps
  seed <ip> <mac> [ms]            pre-resolved ARP entry (age stamp ms,
                                  default 1; the D cache TTL is 300 s,
                                  so long timer traces re-seed mid-run)
  socket <stream|dgram>             socket(2)
  bind <fd> <ip> <port>             bind(2)
  listen <fd> <backlog>             listen(2)
  connect <fd> <ip> <port> <ms>     connect(2) at virtual time ms
  send <fd> <data> <ms>             send(2)
  sendto <fd> <ip> <port> <data> <ms>
  connectpoll <fd> <ms>             connect retry driver
  recv <fd>                         recv(2)
  recvfrom <fd>                     recvfrom(2)
  close <fd> <ms>                   close(2)
  accept <fd>                       accept(2)
  timeout <ms> <limit>              connect timeout sweep
  tick <ms> <want-fired>            advance the timer clock; fired timers
                                    act in descriptor order (this is the
                                    socket shim tickTimers entry point)
  ingest <ms> <hex>                 inbound peer frame (tag: in)
  err <name>            check: last call result
  written <n>           check: last send byte count
  read <n> <data>       check: last recv payload
  src <ip> <port>       check: last recvfrom source
  out <hex|none>        check: last emitted frame, byte-exact
  fd <n>                check: last socket descriptor
  peer <fd> <ip> <port> check: last accept child
  state <fd> <name|none>  check: TCP descriptor state (none: closed fd)
  ready <fd> <0..7>     check: readiness mask (R=1 W=2 E=4)
  port <fd> <n>         check: bound local port
  eof <fd> <0|1>        check: peer FIN reported
  open <fd> <0|1>       check: descriptor open
  softerr <fd> <name>   check: sticky SO_ERROR
  backlog <fd> <n>      check: listener backlog depth
data := "text" | x:hex ; hex := lowercase hex digits.

Usage:
  python3 tools/reference/pktref.py emit     # print derived traces
  python3 tools/reference/pktref.py write    # write derived trace files
  python3 tools/reference/pktref.py --check  # committed traces are exact
"""

import difflib
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "netkraft"
PACKETS = ROOT / "tests" / "packets"


def read(path):
    return path.read_text(encoding="utf-8")


SOCKET_SRC = read(SRC / "posix" / "socket.d")
CONFIG_SRC = read(SRC / "meta" / "config.d")
DISPATCH_SRC = read(SRC / "net" / "ipv4" / "dispatch.d")
UDP_SRC = read(SRC / "net" / "udp" / "endpoint.d")
ICMP_SRC = read(SRC / "net" / "ipv4" / "icmp.d")
WIRE_SRC = read(SRC / "net" / "wire" / "headers.d")
CSUM_SRC = read(SRC / "net" / "wire" / "checksum.d")
TCB_SRC = read(SRC / "net" / "tcp" / "tcb.d")


def must(text, pattern, why):
    if not re.search(pattern, text):
        sys.exit(f"pin check failed: {why} (pattern {pattern!r} not found)")


# ---------------------------------------------------------------------------
# Source pin checks: every constant used below must appear in the D source
# ---------------------------------------------------------------------------

must(SOCKET_SRC, r"private uint issCounter = 1000;", "iss counter base 1000")
must(SOCKET_SRC, r"issCounter \+= 1000;", "iss counter step 1000")
must(SOCKET_SRC, r"POSIX_TCP_EPHEMERAL_FIRST = 49152;", "TCP ephemeral base")
must(
    CONFIG_SRC,
    r"TestLimits = SocketLimits\(8, 8, 4, 2048, 2048, 16\);",
    "TestLimits 8/8/4/2048/2048/16",
)
must(SOCKET_SRC, r"POSIX_TX_RING_BYTES = TestLimits\.txRingBytes;", "TX ring 2048")
must(SOCKET_SRC, r"POSIX_RX_RING_BYTES = TestLimits\.rxRingBytes;", "RX ring 2048")
must(SOCKET_SRC, r"POSIX_TCP_MSS = 1460;", "MSS 1460")
must(SOCKET_SRC, r"seg\[len \+ 0\] = 2; // MSS option", "MSS option kind 2")
must(SOCKET_SRC, r"seg\[len \+ 1\] = 4;", "MSS option length 4")
must(
    SOCKET_SRC,
    r"freeBytes > 65535 \? 65535 : freeBytes",
    "window field = clamped RX ring free bytes",
)
must(TCB_SRC, r"TCPTV_2MSL_TICKS = 2 \* 30_000;", "2MSL 60 s")
must(
    SOCKET_SRC,
    r"tw\.expireMs = nowMs \+ TCPTV_2MSL_TICKS;",
    "TIME_WAIT refresh 2MSL",
)
must(SOCKET_SRC, r"private static void rstAnswerFields", "RST answer field chooser")
must(SOCKET_SRC, r"seq = th\.ackNum\(\);", "RST answer seq = peer ack when set")
must(
    SOCKET_SRC,
    r"ack = SeqForeign\(th\.seqNum\(\)\)\.add\(segLen\)\.raw;",
    "RST answer ack = input seq + SEG.LEN",
)
must(
    SOCKET_SRC,
    r"flags = cast\(ubyte\)\(TCP_RST \| TCP_ACK\);",
    "RST answer carries ACK for a no-ACK input",
)
must(
    SOCKET_SRC,
    r"if \(th\.isFin\(\)\)\s*\n\s*segLen \+= 1;",
    "SEG.LEN counts the FIN octet",
)
# Timer clock (ticket 30c78c23e2): the shim drives tcb.d arithmetic.
must(TCB_SRC, r"TCPTV_RTOBASE_TICKS = 3_000;", "RTO base 3 s")
must(TCB_SRC, r"TCPTV_MIN_TICKS = 1_000;", "RTO floor 1 s")
must(TCB_SRC, r"TCP_MAXRXTSHIFT = 12;", "max retransmit shift 12")
must(
    TCB_SRC,
    r"enum ulong TCPTV_REXMTMAX_TICKS = 64_000;",
    "retransmit cap 64 s",
)
must(
    TCB_SRC,
    r"BSD_TCP_BACKOFFS = \[1, 2, 4, 8, 16, 32, 64, 64, 64, 64, 64, 64\];",
    "BSD backoff list",
)
must(
    TCB_SRC,
    r"BSD_TCP_SYN_BACKOFFS = \[1, 1, 1, 1, 1, 2, 4, 8, 16, 32, 64, 64\];",
    "BSD SYN backoff list",
)
must(SOCKET_SRC, r"ri\.t_srtt = TCPTV_RTOBASE_TICKS;", "shim RttInf pins RTO base")
must(SOCKET_SRC, r"ri\.t_rttmin = TCPTV_MIN_TICKS;", "shim RttInf pins RTO floor")
must(
    TCB_SRC,
    r"RFC6298_INITIAL_RTO_TICKS = 1_000;",
    "RFC 6298 initial RTO 1 s (ticket 8da92f8137)",
)
must(SOCKET_SRC, r"POSIX_PERSIST_BASE_MS = 6_000;", "persist base 6 s")
must(SOCKET_SRC, r"POSIX_PERSIST_MAX_MS = 64_000;", "persist cap 64 s")
must(SOCKET_SRC, r"POSIX_KEEP_IDLE_MS = 75_000;", "keep-alive idle 75 s")
must(SOCKET_SRC, r"POSIX_KEEP_INTVL_MS = 75_000;", "keep-alive interval 75 s")
must(SOCKET_SRC, r"POSIX_KEEP_PROBES_MAX = 8;", "keep-alive probe cap 8")
must(
    SOCKET_SRC,
    r"if \(s\.sndUna == s\.sndNxt\)\s*\n\s*s\.tt_rexmt\.clear\(\);",
    "full ack stops the RTO timer",
)
must(
    SOCKET_SRC,
    r"else if \(s\.tt_rexmt\.armed\)\s*\n\s*\{\s*\n\s*armShimRexmt\(s\.tt_rexmt, s\.tt_rexmt\.mode, s\.tt_rexmt\.shift, nowMs\);\s*\n\s*noteDeadline\(s\.tt_rexmt\.deadline\);",
    "partial ack restarts the RTO timer at the current shift",
)
must(
    SOCKET_SRC,
    r"if \(nowMs < nextTimerDeadlineMs\)\s*\n\s*return 0;",
    "idle ticks skip the scan via the cached deadline",
)
must(DISPATCH_SRC, r"ipOut\.identification\(0\);", "icmp reply tx ip id is 0")
must(DISPATCH_SRC, r"ip\.identification\(0\);", "tx ip id is 0 (RFC 6864)")
must(DISPATCH_SRC, r"ubyte defaultTtl = 64;", "default TTL 64")
must(
    DISPATCH_SRC,
    r"buildIpv4Frame\(\s*dstMac,\s*dstIp,\s*protocol,\s*payload,\s*true,",
    "DF set on routed sends",
)
must(UDP_SRC, r"UDP_EPHEMERAL_FIRST = 49152;", "UDP ephemeral base")
must(CSUM_SRC, r"return csum == 0 \? 0xFFFF : csum;", "UDP zero-checksum map")
must(ICMP_SRC, r"size_t maxQuote = origIhl \+ 8;", "error quote IHL + 8")
must(WIRE_SRC, r"IPV4_FLAG_DF = 0x02;", "DF flag value")
must(WIRE_SRC, r"TCP_FIN = 0x01;", "FIN value")
must(WIRE_SRC, r"TCP_SYN = 0x02;", "SYN value")
must(WIRE_SRC, r"TCP_RST = 0x04;", "RST value")
must(WIRE_SRC, r"TCP_PSH = 0x08;", "PSH value")
must(WIRE_SRC, r"TCP_ACK = 0x10;", "ACK value")
must(WIRE_SRC, r"IPPROTO_ICMP = 1;", "proto ICMP")
must(WIRE_SRC, r"IPPROTO_TCP = 6;", "proto TCP")
must(WIRE_SRC, r"IPPROTO_UDP = 17;", "proto UDP")
must(WIRE_SRC, r"ICMP_DEST_UNREACH = 3;", "type 3")
must(WIRE_SRC, r"ETH_P_IP = 0x0800;", "ethertype IP")

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10

# Timer constants (pinned above): the shim RttInf carries no measured
# sample, so the timer path programs the RFC 6298 2.3 initial RTO of
# 1 s (ticket 8da92f8137), not the TCPTV_RTOBASE seed: computed_rto =
# 1000 * backoffs[shift], capped at TCPTV_REXMTMAX.
RTO_BASE = 1000
REXMTMAX = 64000
MAXRXTSHIFT = 12
BSD_BACKOFFS = [1, 2, 4, 8, 16, 32, 64, 64, 64, 64, 64, 64]
BSD_SYN_BACKOFFS = [1, 1, 1, 1, 1, 2, 4, 8, 16, 32, 64, 64]
PERSIST_BASE = 6000
PERSIST_MAX = 64000
KEEP_IDLE = 75000
KEEP_INTVL = 75000
KEEP_MAX = 8
TW_2MSL = 60000
# Delayed ACK policy pinned in src/netkraft/meta/config.d
# DeterminizationPolicy (ticket 85f7fd8cdb): delackTimeoutMs and
# delackEveryNSegs.
DELACK_MS = 200
DELACK_EVERY_N = 2
# ---------------------------------------------------------------------------
# RFC 1071 checksum (one's complement, right-padded odd tail)
# ---------------------------------------------------------------------------


def _fold(b, init=0):
    s = init
    for i in range(0, len(b) - 1, 2):
        s += (b[i] << 8) | b[i + 1]
    if len(b) % 2:
        s += b[-1] << 8
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def checksum(b, init=0):
    return (~_fold(b, init)) & 0xFFFF


def rst_answer(flags, seq, ack, dlen):
    """Fields of the reset that answers a segment matching no
    connection or a non-SYN at a listener (ticket a88e963834). RFC 793
    Section 3.4 group 1 and RFC 9293 Section 3.10.7.1: an ACK input
    gets <SEQ=SEG.ACK><CTL=RST>; every other input gets
    <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>. SEG.LEN counts payload,
    SYN, and FIN octets."""
    if flags & ACK:
        return ack, 0, RST
    seg_len = dlen + (1 if flags & SYN else 0) + (1 if flags & FIN else 0)
    return 0, (seq + seg_len) & 0xFFFFFFFF, RST | ACK


def ip_bytes(text):
    return bytes(int(p) for p in text.split("."))


def mac_bytes(text):
    return bytes(int(p, 16) for p in text.split(":"))


def seq_gt(a, b):
    diff = (a - b) & 0xFFFFFFFF
    return 0 < diff < 0x80000000


def hexs(b):
    return b.hex()


class Ref:
    """Virtual host mirroring the pinned sequencer rule set from the RFCs."""

    LOCAL = "10.0.2.15"
    GW = "10.0.2.2"
    PEER = "10.0.2.2"
    PEER_MAC = "52:54:00:aa:bb:cc"

    def __init__(self, lines):
        self.lines = lines
        self.ip_id = 0  # pinned: dispatch.d sends 0 (RFC 6864 section 4)
        self.iss = 1000  # pinned: socket.d counter base
        self.tcp_eph = 49152  # pinned: RFC 6335 private-use base
        self.udp_eph = 49152
        self.tcp = [None] * 8  # fd 8..15 == base 8 (pinned layout)
        self.udp = [None] * 8  # fd 0..7
        self.udp_end = [None] * 8  # endpoint slots: (port, queue)
        self.time_waits = [None] * 16
        self.udp_ghost = None  # unused by the corpus

    # -- frame construction ------------------------------------------------

    def frame(self, dst_mac, proto, seg):
        """Ethernet + IPv4 wrapper. The IPv4 id is constant 0 (pinned
        dispatch.d rule, RFC 6864 section 4); DF and TTL 64 are pinned
        there too."""
        total = 20 + len(seg)
        ip = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0x00,
            total,
            self.ip_id,
            0x4000,
            64,
            proto,
            0,
            ip_bytes(self.LOCAL),
            ip_bytes(self.PEER),
        )
        c = checksum(ip)
        ip = ip[:10] + struct.pack("!H", c) + ip[12:]
        return (
            mac_bytes(self.PEER_MAC)
            + mac_bytes("52:54:00:12:34:56")
            + b"\x08\x00"
            + ip
            + seg
        )

    def tcp_seg(self, sp, dp, seq, ack, flags, wnd, src, dst, payload=b"", opts=b""):
        """RFC 793 TCP header + optional MSS option + RFC 1071 checksum."""
        doff = (20 + len(opts)) // 4
        hdr = struct.pack(
            "!HHIIBBHHH",
            sp,
            dp,
            seq & 0xFFFFFFFF,
            ack & 0xFFFFFFFF,
            doff << 4,
            flags,
            wnd,
            0,
            0,
        )
        seg = hdr + opts + payload
        pseudo = ip_bytes(src) + ip_bytes(dst) + struct.pack("!BBH", 0, 6, len(seg))
        c = checksum(seg, _fold(pseudo))
        return seg[:16] + struct.pack("!H", c) + seg[18:]

    def udp_seg(self, sp, dp, payload, src, dst):
        """RFC 768 header; a computed checksum of zero transmits 0xFFFF."""
        hdr = struct.pack("!HHHH", sp, dp, 8 + len(payload), 0)
        seg = hdr + payload
        pseudo = ip_bytes(src) + ip_bytes(dst) + struct.pack("!BBH", 0, 17, len(seg))
        c = checksum(seg, _fold(pseudo))
        if c == 0:
            c = 0xFFFF  # pinned endpoint rule, per RFC 768
        return seg[:6] + struct.pack("!H", c) + seg[8:]

    def mss_opt(self):
        return b"\x02\x04\x05\xb4"  # kind 2, len 4, MSS 1460 (pinned)

    def emit(self, seg, proto, dst_mac=PEER_MAC):
        """Record one expected host->peer frame as the next 'out' check."""
        f = self.frame(mac_bytes(dst_mac), proto, seg)
        self.lines.append(f"out {hexs(f)}")
        return f

    def out_none(self):
        self.lines.append("out none")

    def seed(self, ip, mac, ms):
        """Re-stamp the ARP entry at virtual time ms. The D cache
        entry ages from the stamp (TTL 300 s pinned in arp.d), so
        traces that run past it re-seed to keep the peer resolvable."""
        self.c("seed", ip, mac, ms)

    def peer_frame(self, proto, seg, ipid=9001):
        """Build one peer->host frame for an 'ingest' step."""
        total = 20 + len(seg)
        ip = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0x00,
            total,
            ipid,
            0x0000,
            64,
            proto,
            0,
            ip_bytes(self.PEER),
            ip_bytes(self.LOCAL),
        )
        c = checksum(ip)
        ip = ip[:10] + struct.pack("!H", c) + ip[12:]
        return (
            mac_bytes("52:54:00:12:34:56")
            + mac_bytes(self.PEER_MAC)
            + b"\x08\x00"
            + ip
            + seg
        )

    # -- socket-level rules (RFC 793 event arms at socket granularity) -----

    def c(self, *parts):
        self.lines.append(" ".join(str(p) for p in parts))

    def socket(self, kind):
        fam = 0 if kind == "dgram" else 8
        slots = self.udp if fam == 0 else self.tcp
        idx = next(i for i, s in enumerate(slots) if s is None)
        slots[idx] = {
            "state": "closed",
            "lport": 0,
            "laddr": self.LOCAL,
            "peer": None,
            "hasPeer": False,
            "sndUna": 0,
            "sndNxt": 0,
            "rcvNxt": 0,
            "sndWnd": 0,
            "sndWl1": 0,
            "sndWl2": 0,
            "sndWlValid": False,
            "synAcked": False,
            "finSent": False,
            "eof": False,
            "soft": "ok",
            "tx": bytearray(),
            "txSent": 0,
            "rx": bytearray(),
            "backlog": [],
            "blLimit": 0,
            "since": 0,
            "didBind": False,
            "appClosed": False,
            "endSlot": None,
            "udpPeer": None,
            "iss": 0,
            "rexmt": None,
            "persist": None,
            "persistIntvl": 0,
            "keep": None,
            "keepProbes": 0,
            "delack": None,
            "pendingAck": False,
            "delackSegs": 0,
        }
        fd = fam + idx
        self.c("socket", kind)
        self.c("fd", fd)
        self.fd = fd
        return fd

    def bind(self, fd, ip, port):
        self.c("bind", fd, ip, port)
        self.c("err ok")
        s = self.slot(fd)
        if fd < 8:
            slot = self.end_bind(port)
            s["endSlot"] = slot
            s["lport"] = self.udp_end[slot][0]
        else:
            s["lport"] = port
            s["didBind"] = True

    def end_bind(self, port):
        idx = next(i for i, e in enumerate(self.udp_end) if e is None)
        if port == 0:
            port = self.udp_eph
            self.udp_eph += 1
        self.udp_end[idx] = (port, [])
        return idx

    def slot(self, fd):
        return (self.udp if fd < 8 else self.tcp)[fd - (0 if fd < 8 else 8)]

    def listen(self, fd, backlog):
        s = self.slot(fd)
        s["state"] = "listen"
        s["blLimit"] = backlog
        self.c("listen", fd, backlog)
        self.c("err ok")

    def next_iss(self):
        self.iss += 1000  # pinned counter step
        return self.iss

    def pick_tcp_port(self):
        while True:
            p = self.tcp_eph
            self.tcp_eph = 49152 if p == 65535 else p + 1
            taken = any(s is not None and s["lport"] == p for s in self.tcp) or any(
                tw is not None and tw["lport"] == p for tw in self.time_waits
            )
            if not taken:
                return p

    # -- timer mirror (socket.d tickTimers, ticket 30c78c23e2) ----------

    def _rto(self, shift, mode="data"):
        """computed_rto with the shim RttInf (never measured): the
        RFC 6298 1 s initial RTO times the pinned BSD backoff entry,
        capped at TCPTV_REXMTMAX (ticket 8da92f8137)."""
        table = BSD_SYN_BACKOFFS if mode == "syn" else BSD_BACKOFFS
        mult = table[shift] if shift < len(table) else 64
        iv = RTO_BASE * mult
        return min(iv, REXMTMAX)

    def _flush_seg(self, s, ms):
        """Mirror flushSegment: move one un-sent ring segment onto the
        wire, capped by the peer window and MSS. Returns the raw TCP
        segment or None. Arming the RTO timer follows the send."""
        if s["state"] != "established" or len(s["tx"]) == s["txSent"]:
            return None
        inflight = s["sndNxt"] - s["sndUna"] - (0 if s["synAcked"] else 1)
        room = max(s["sndWnd"] - inflight, 0)
        n = min(len(s["tx"]) - s["txSent"], 1460, room)
        if n == 0:
            return None
        chunk = bytes(s["tx"][s["txSent"] : s["txSent"] + n])
        seg = self.tcp_seg(
            s["lport"],
            s["peer"][1],
            s["sndNxt"],
            s["rcvNxt"],
            PSH | ACK,
            2048 - len(s["rx"]),
            self.LOCAL,
            s["peer"][0],
            payload=chunk,
        )
        s["sndNxt"] = (s["sndNxt"] + n) & 0xFFFFFFFF
        s["txSent"] += n
        if s["rexmt"] is None:
            s["rexmt"] = {"shift": 0, "deadline": ms + self._rto(0), "mode": "data"}
        self._clear_delack(s)  # the data frame carries the pending ACK
        return seg

    def _rexmit_seg(self, s):
        """Mirror rexmitSlot: repeat the oldest outstanding octets.
        Any frame it builds carries the current rcv_nxt."""
        self._clear_delack(s)
        if not s["synAcked"]:
            if s["state"] == "synRcvd":
                return self.tcp_seg(
                    s["lport"],
                    s["peer"][1],
                    (s["sndNxt"] - 1) & 0xFFFFFFFF,
                    s["rcvNxt"],
                    SYN | ACK,
                    2048 - len(s["rx"]),
                    self.LOCAL,
                    s["peer"][0],
                    opts=self.mss_opt(),
                )
            return self.tcp_seg(
                s["lport"],
                s["peer"][1],
                (s["sndNxt"] - 1) & 0xFFFFFFFF,
                0,
                SYN,
                2048 - len(s["rx"]),
                self.LOCAL,
                s["peer"][0],
                opts=self.mss_opt(),
            )
        if s["txSent"] > 0:
            chunk = bytes(s["tx"][: min(s["txSent"], 1460)])
            return self.tcp_seg(
                s["lport"],
                s["peer"][1],
                s["sndUna"],
                s["rcvNxt"],
                PSH | ACK,
                2048 - len(s["rx"]),
                self.LOCAL,
                s["peer"][0],
                payload=chunk,
            )
        return None

    def _clear_delack(self, s):
        """Mirror sendSlotSegment: an emitted frame carries the current
        rcv_nxt, so it discharges any delayed ACK (ticket 85f7fd8cdb)."""
        s["pendingAck"] = False
        s["delackSegs"] = 0
        s["delack"] = None

    def _ack_seg(self, s):
        """Mirror the bare ACK the persist and keep-alive arms send."""
        self._clear_delack(s)
        return self.tcp_seg(
            s["lport"],
            s["peer"][1],
            s["sndNxt"],
            s["rcvNxt"],
            ACK,
            2048 - len(s["rx"]),
            self.LOCAL,
            s["peer"][0],
        )

    def _drop_timeout(self, s):
        """Mirror dropTimedOut: latched timeout, rings cleared."""
        s["rexmt"] = None
        s["persist"] = None
        s["persistIntvl"] = 0
        s["keep"] = None
        s["keepProbes"] = 0
        s["delack"] = None
        s["pendingAck"] = False
        s["delackSegs"] = 0
        s["state"] = "closed"
        s["soft"] = "timeout"
        s["rx"] = bytearray()
        s["tx"] = bytearray()
        s["txSent"] = 0

    def tick(self, ms):
        """Advance the timer clock to ms: mirror SocketTable.tickTimers.
        Each armed timer fires at most once per tick, in descriptor
        order. txLen (the frame the out check reads) follows D exactly:
        it starts empty and only the retransmit, persist, keep-alive
        probe, and delayed-ack deadline arms assign it; drop and defer
        arms leave it alone."""
        for i, tw in enumerate(self.time_waits):
            if tw is not None and ms >= tw["expireMs"]:
                self.time_waits[i] = None
        fired = 0
        last_tx = None  # frame bytes the last assigning arm wrote
        for s in self.tcp:
            if s is None or s["state"] == "closed":
                continue
            if s["rexmt"] is not None and s["rexmt"]["deadline"] <= ms:
                fired += 1
                if s["rexmt"]["shift"] > MAXRXTSHIFT:
                    self._drop_timeout(s)
                    continue
                seg = self._rexmit_seg(s)
                last_tx = self.wrap(seg) if seg is not None else None
                s["rexmt"]["shift"] += 1
                s["rexmt"]["deadline"] = ms + self._rto(
                    s["rexmt"]["shift"], s["rexmt"]["mode"]
                )
            if s["state"] == "closed":
                continue
            if s["persist"] is not None and s["persist"]["deadline"] <= ms:
                fired += 1
                if s["sndWnd"] > 0:
                    s["persist"] = None
                    s["persistIntvl"] = 0
                    seg = self._flush_seg(s, ms)
                    last_tx = self.wrap(seg) if seg is not None else None
                    continue
                last_tx = self.wrap(self._ack_seg(s))
                s["persistIntvl"] = min(s["persistIntvl"] * 2, PERSIST_MAX)
                s["persist"]["deadline"] = ms + s["persistIntvl"]
            if s["state"] == "closed":
                continue
            if s["keep"] is not None and s["keep"]["deadline"] <= ms:
                if s["state"] != "established":
                    s["keep"] = None
                    continue
                if (
                    s["rexmt"] is not None
                    or s["persist"] is not None
                    or len(s["tx"]) != s["txSent"]
                ):
                    s["keep"]["deadline"] = ms + KEEP_INTVL
                    continue
                fired += 1
                s["keepProbes"] += 1
                if s["keepProbes"] > KEEP_MAX:
                    self._drop_timeout(s)
                    continue
                last_tx = self.wrap(self._ack_seg(s))
                s["keep"]["deadline"] = ms + KEEP_INTVL
            if s["state"] == "closed":
                continue
            if s["delack"] is not None and s["delack"]["deadline"] <= ms:
                # Delayed-ACK deadline arm (ticket 85f7fd8cdb): the
                # application stayed silent. Emit the held ACK.
                fired += 1
                if s["pendingAck"] and s["state"] == "established":
                    last_tx = self.wrap(self._ack_seg(s))
                s["pendingAck"] = False
                s["delackSegs"] = 0
                s["delack"] = None
        self.c("tick", ms, fired)
        if last_tx is not None:
            self.lines.append(f"out {hexs(last_tx)}")
        else:
            self.out_none()

    def wrap(self, seg):
        """Wrap one TCP segment into a frame (steps the ip id counter)
        without recording an out check."""
        return self.frame(mac_bytes(self.PEER_MAC), 6, seg)

    def connect(self, fd, ip, port, ms):
        s = self.slot(fd)
        if not s["lport"]:
            s["lport"] = self.pick_tcp_port()
        s["peer"] = (ip, port)
        s["hasPeer"] = True
        s["iss"] = self.next_iss()
        s["sndUna"] = s["iss"]
        s["sndNxt"] = s["iss"] + 1  # SYN occupies one number (RFC 793)
        s["rcvNxt"] = 0
        s["state"] = "synSent"
        s["since"] = ms
        # connect arms tt_rexmt with the RexmtSyn mode (pinned).
        s["rexmt"] = {"shift": 0, "deadline": ms + self._rto(0, "syn"), "mode": "syn"}
        seg = self.tcp_seg(
            s["lport"],
            port,
            s["iss"],
            0,
            SYN,
            2048,
            self.LOCAL,
            ip,
            opts=self.mss_opt(),
        )
        self.c("connect", fd, ip, port, ms)
        self.c("err wouldBlock")
        self.emit(seg, 6)

    def accept(self, fd, want_fd, peer_ip, peer_port):
        s = self.slot(fd)
        child = s["backlog"].pop(0)
        self.c("accept", fd)
        self.c("err ok")
        self.c("peer", 8 + child, peer_ip, peer_port)

    def accept_would_block(self, fd):
        self.c("accept", fd)
        self.c("err wouldBlock")

    def send(self, fd, data, ms, text):
        s = self.slot(fd)
        if fd < 8:
            ip, port = s["udpPeer"]
            seg = self.udp_seg(s["lport"], port, data, self.LOCAL, ip)
            self.c("send", fd, text, ms)
            self.c("err ok")
            self.c("written", len(data))
            self.emit(seg, 17)
            return
        space = 2048 - len(s["tx"])  # pinned TX ring size
        n = min(len(data), space)
        s["tx"] += data[:n]
        seg = self._flush_seg(s, ms)
        if s["sndWnd"] == 0 and len(s["tx"]) > s["txSent"] and s["persist"] is None:
            s["persistIntvl"] = PERSIST_BASE
            s["persist"] = {"deadline": ms + PERSIST_BASE}
        self.c("send", fd, text, ms)
        self.c("err ok")
        self.c("written", n)
        if seg:
            self.emit(seg, 6)
        else:
            self.out_none()

    def sendto(self, fd, ip, port, data, ms, text):
        s = self.slot(fd)
        if s["endSlot"] is None:
            s["endSlot"] = self.end_bind(0)  # implicit bind (pinned)
            s["lport"] = self.udp_end[s["endSlot"]][0]
        seg = self.udp_seg(s["lport"], port, data, self.LOCAL, ip)
        self.c("sendto", fd, ip, port, text, ms)
        self.c("err ok")
        self.c("written", len(data))
        self.emit(seg, 17)

    def connect_udp(self, fd, ip, port, ms):
        s = self.slot(fd)
        if s["endSlot"] is None:
            s["endSlot"] = self.end_bind(0)
            s["lport"] = self.udp_end[s["endSlot"]][0]
        s["udpPeer"] = (ip, port)
        self.c("connect", fd, ip, port, ms)
        self.c("err ok")
        self.out_none()

    def recv(self, fd, n, text, src=None, sport=None):
        s = self.slot(fd)
        if fd < 8:
            queue = self.udp_end[s["endSlot"]][1]
            assert len(queue) == 1 and len(queue[0][2]) == n
            got_ip, got_port, _ = queue.pop(0)
            assert (got_ip, got_port) == (src, sport)
        else:
            assert len(s["rx"]) == n
            s["rx"] = bytearray()
        self.c("recv", fd)
        self.c("err ok")
        self.c("read", n, text)
        if src is not None:
            self.c("src", src, sport)

    def recv_would_block(self, fd):
        self.c("recv", fd)
        self.c("err wouldBlock")

    def recv_eof(self, fd):
        self.c("recv", fd)
        self.c("err ok")
        self.c("read", 0, '""')

    def recv_err(self, fd, name):
        self.c("recv", fd)
        self.c("err", name)

    def close(self, fd, ms):
        self.c("close", fd, ms)
        self.c("err ok")
        if fd < 8:
            s = self.udp[fd]
            if s is not None and s["endSlot"] is not None:
                self.udp_end[s["endSlot"]] = None
            self.udp[fd] = None
            self.out_none()
            return
        idx = fd - 8
        s = self.tcp[idx]
        seg = None
        if s["state"] == "listen":
            for c in s["backlog"]:
                self.tcp[c] = None
            self.tcp[idx] = None
            self.out_none()
            return
        if (
            s["hasPeer"]
            and s["state"] in ("established", "closeWait")
            and not s["finSent"]
        ):
            s["finSent"] = True
            seg = self.tcp_seg(
                s["lport"],
                s["peer"][1],
                s["sndNxt"],
                s["rcvNxt"],
                FIN | ACK,
                2048 - len(s["rx"]),
                self.LOCAL,
                s["peer"][0],
            )
            s["sndNxt"] = (s["sndNxt"] + 1) & 0xFFFFFFFF
            s["state"] = "finWait1" if s["state"] == "established" else "lastAck"
            s["appClosed"] = True
            s["keep"] = None
            s["persist"] = None
            s["persistIntvl"] = 0
            self._clear_delack(s)  # the FIN frame carries the pending ACK
        elif s["hasPeer"] and s["state"] in ("synSent", "synRcvd"):
            # close during an open handshake: RFC 793 page 22 allows RST.
            seg = self.tcp_seg(
                s["lport"],
                s["peer"][1],
                s["sndNxt"],
                0,
                RST,
                2048 - len(s["rx"]),
                self.LOCAL,
                s["peer"][0],
            )
            self.tcp[idx] = None
        else:
            self.tcp[idx] = None
        if seg:
            self.emit(seg, 6)
        else:
            self.out_none()

    def _enter_time_wait(self, idx, ms):
        s = self.tcp[idx]
        for i, tw in enumerate(self.time_waits):
            if tw is not None and ms >= tw["expireMs"]:
                self.time_waits[i] = None
        chosen = next((i for i, tw in enumerate(self.time_waits) if tw is None), None)
        if chosen is None:
            chosen = min(
                range(len(self.time_waits)),
                key=lambda i: self.time_waits[i]["expireMs"],
            )
        self.time_waits[chosen] = {
            "lport": s["lport"],
            "peer": s["peer"],
            "sndNxt": s["sndNxt"],
            "rcvNxt": s["rcvNxt"],
            "expireMs": ms + TW_2MSL,
        }
        if s["appClosed"]:
            self.tcp[idx] = None

    def slot_end(self, fd):
        return self.udp[fd]["endSlot"] if self.udp[fd] else None

    # -- checks against state ----------------------------------------------

    def state(self, fd, name):
        self.c("state", fd, name)

    def ready(self, fd, bits):
        self.c("ready", fd, bits)

    def port(self, fd, n):
        self.c("port", fd, n)

    def eof(self, fd, v):
        self.c("eof", fd, v)

    def opened(self, fd, v):
        self.c("open", fd, v)

    def softerr(self, fd, name):
        self.c("softerr", fd, name)

    def backlog(self, fd, n):
        self.c("backlog", fd, n)

    # -- inbound frame processing (mirror of the RFC 793 event arms) -------

    def on_tcp(self, ms, seg):
        """Process one peer TCP segment; return the reply segment or None."""
        sp, dp, seq, ack, off_flags, flags, wnd, _c, _u = struct.unpack(
            "!HHIIBBHHH", seg[:20]
        )
        hlen = (off_flags >> 4) * 4
        data = seg[hlen:]

        midx = tw_idx = lidx = None
        for i, s in enumerate(self.tcp):
            if (
                s is not None
                and s["hasPeer"]
                and s["lport"] == dp
                and s["peer"] == (self.PEER, sp)
            ):
                midx = i
                break
        if midx is None:
            for i, tw in enumerate(self.time_waits):
                if (
                    tw is not None
                    and tw["lport"] == dp
                    and tw["peer"] == (self.PEER, sp)
                ):
                    tw_idx = i
                    break
        if midx is None and tw_idx is not None:
            tw = self.time_waits[tw_idx]
            if ms >= tw["expireMs"]:
                self.time_waits[tw_idx] = None
                tw_idx = None
            else:
                if (flags & SYN) and not (flags & ACK):
                    for i, s in enumerate(self.tcp):
                        if (
                            s is not None
                            and s["state"] == "listen"
                            and s["lport"] == dp
                        ):
                            lidx = i
                            break
                    if lidx is not None and seq_gt(seq, tw["rcvNxt"]):
                        self.time_waits[tw_idx] = None
                        tw_idx = None
                if tw_idx is not None:
                    if flags & RST:
                        return None
                    if (
                        (flags & FIN)
                        or seq != tw["rcvNxt"]
                        or len(data) > 0
                        or (flags & SYN)
                    ):
                        tw["expireMs"] = ms + TW_2MSL
                        return self.tcp_seg(
                            dp,
                            sp,
                            tw["sndNxt"],
                            tw["rcvNxt"],
                            ACK,
                            0,
                            self.LOCAL,
                            self.PEER,
                        )
                    return None
        if midx is None:
            for i, s in enumerate(self.tcp):
                if s is not None and s["state"] == "listen" and s["lport"] == dp:
                    lidx = i
                    break
        if midx is None and lidx is None:
            if flags & RST:
                return None  # RFC 793: never answer a reset with a reset
            seqv, ackv, flg = rst_answer(flags, seq, ack, len(data))
            return self.tcp_seg(dp, sp, seqv, ackv, flg, 0, self.LOCAL, self.PEER)

        idx = midx if midx is not None else lidx
        s = self.tcp[idx]

        if flags & RST:
            if lidx is None and s["state"] not in ("closed", "listen"):
                if s["appClosed"]:
                    self.tcp[idx] = None
                    return None
                s["soft"] = "connRefused" if s["state"] == "synSent" else "closed"
                s["state"] = "closed"
                s["rx"] = bytearray()
                s["tx"] = bytearray()
                s["txSent"] = 0
                s["rexmt"] = None
                s["persist"] = None
                s["persistIntvl"] = 0
                s["keep"] = None
                s["keepProbes"] = 0
                s["delack"] = None
                s["pendingAck"] = False
                s["delackSegs"] = 0
            return None

        if lidx is not None:
            if not flags & SYN:
                seqv, ackv, flg = rst_answer(flags, seq, ack, len(data))
                return self.tcp_seg(dp, sp, seqv, ackv, flg, 0, self.LOCAL, self.PEER)
            cidx = next(i for i, t in enumerate(self.tcp) if t is None)
            if len(s["backlog"]) >= s["blLimit"] or cidx is None:
                return None
            child = {
                "state": "synRcvd",
                "lport": s["lport"],
                "laddr": self.LOCAL,
                "peer": (self.PEER, sp),
                "hasPeer": True,
                "iss": self.next_iss(),
                "sndUna": 0,
                "sndNxt": 0,
                "rcvNxt": (seq + 1) & 0xFFFFFFFF,
                "sndWnd": wnd,
                "sndWl1": (seq + 1) & 0xFFFFFFFF,
                "sndWl2": 0,
                "sndWlValid": True,
                "synAcked": False,
                "finSent": False,
                "eof": False,
                "soft": "ok",
                "tx": bytearray(),
                "txSent": 0,
                "rx": bytearray(),
                "backlog": [],
                "blLimit": 0,
                "since": ms,
                "didBind": True,
                "endSlot": None,
                "udpPeer": None,
                "rexmt": None,
                "persist": None,
                "persistIntvl": 0,
                "keep": None,
                "keepProbes": 0,
                "delack": None,
                "pendingAck": False,
                "delackSegs": 0,
            }
            child["sndUna"] = child["iss"]
            child["sndNxt"] = (child["iss"] + 1) & 0xFFFFFFFF
            child["appClosed"] = False
            self.tcp[cidx] = child
            s["backlog"].append(cidx)
            # The child arms tt_rexmt (RexmtSyn) for its SYN,ACK.
            child["rexmt"] = {
                "shift": 0,
                "deadline": ms + self._rto(0, "syn"),
                "mode": "syn",
            }
            return self.tcp_seg(
                child["lport"],
                sp,
                child["iss"],
                child["rcvNxt"],
                SYN | ACK,
                2048 - len(child["rx"]),
                self.LOCAL,
                self.PEER,
                opts=self.mss_opt(),
            )

        # Any peer segment on a live quad restarts the keep-alive idle
        # timer and clears the probe count (pinned input reset).
        s["keepProbes"] = 0
        s["keep"] = {"deadline": ms + KEEP_IDLE}

        if s["state"] == "synSent" and (flags & SYN) and (flags & ACK):
            if ack != (s["sndUna"] + 1) & 0xFFFFFFFF:
                return None
            s["rcvNxt"] = (seq + 1) & 0xFFFFFFFF
            s["sndWnd"] = wnd
            s["sndWl1"] = s["rcvNxt"]
            s["sndWl2"] = ack
            s["sndWlValid"] = True
            s["synAcked"] = True
            s["sndUna"] = ack
            s["rexmt"] = None  # full ack: the RTO timer stops
            s["state"] = "established"
            return self.tcp_seg(
                s["lport"],
                s["peer"][1],
                s["sndNxt"],
                s["rcvNxt"],
                ACK,
                2048 - len(s["rx"]),
                self.LOCAL,
                s["peer"][0],
            )

        if flags & ACK:
            self._advance_ack(s, ack, ms)
            # RFC 793 3.9 window rule via the tracking pair (ticket
            # deffa899f5), mirroring windowMayAdvance in socket.d.
            if self._window_may_advance(s, seq, ack, wnd, bool(flags & FIN)):
                s["sndWnd"] = wnd
                s["sndWl1"] = seq
                s["sndWl2"] = ack
                s["sndWlValid"] = True
            if s["sndWnd"] == 0 and len(s["tx"]) > s["txSent"] and s["persist"] is None:
                s["persistIntvl"] = PERSIST_BASE
                s["persist"] = {"deadline": ms + PERSIST_BASE}
            elif s["persist"] is not None and s["sndWnd"] > 0:
                # Peer reopened the window: stop probing, release bytes.
                s["persist"] = None
                s["persistIntvl"] = 0
                seg = self._flush_seg(s, ms)
                if seg is not None:
                    return seg
            if s["finSent"] and ack == s["sndNxt"]:
                if s["state"] == "lastAck":
                    self.tcp[idx] = None
                    return None
                elif s["state"] == "finWait1":
                    s["state"] = "finWait2"
                elif s["state"] == "closing":
                    self._enter_time_wait(idx, ms)
                    return None

        if s["state"] == "synRcvd" and (flags & SYN) and not (flags & ACK):
            return self.tcp_seg(
                s["lport"],
                s["peer"][1],
                (s["sndNxt"] - 1) & 0xFFFFFFFF,
                s["rcvNxt"],
                SYN | ACK,
                2048 - len(s["rx"]),
                self.LOCAL,
                self.PEER,
                opts=self.mss_opt(),
            )

        if data and s["state"] in ("established", "synRcvd", "finWait1", "finWait2"):
            room = 2048 - len(s["rx"])  # pinned RX ring cap
            take = data[:room]
            in_order = seq == s["rcvNxt"]
            s["rx"] += take
            s["rcvNxt"] = (s["rcvNxt"] + len(take)) & 0xFFFFFFFF
            # RFC 1122 delayed ACK (ticket 85f7fd8cdb): in-order data on
            # an established quad that does not answer to an immediate
            # ACK holds its acknowledgement. It rides the ack field of
            # the next host-emitted frame, else the deadline emits it.
            if (
                s["state"] == "established"
                and not (flags & (SYN | FIN))
                and in_order
                and s["delackSegs"] + 1 < DELACK_EVERY_N
            ):
                s["pendingAck"] = True
                s["delackSegs"] = min(s["delackSegs"] + 1, 255)
                s["delack"] = {"deadline": ms + DELACK_MS}
                return None
            return self.tcp_seg(
                s["lport"],
                s["peer"][1],
                s["sndNxt"],
                s["rcvNxt"],
                ACK,
                2048 - len(s["rx"]),
                self.LOCAL,
                s["peer"][0],
            )

        if (flags & FIN) and (seq + len(data)) & 0xFFFFFFFF == s["rcvNxt"]:
            s["rcvNxt"] = (s["rcvNxt"] + 1) & 0xFFFFFFFF  # FIN occupies 1
            s["eof"] = True
            if s["state"] in ("established", "synRcvd"):
                s["state"] = "closeWait"
                return self.tcp_seg(
                    s["lport"],
                    s["peer"][1],
                    s["sndNxt"],
                    s["rcvNxt"],
                    ACK,
                    2048 - len(s["rx"]),
                    self.LOCAL,
                    s["peer"][0],
                )
            if s["state"] == "finWait1":
                s["state"] = "closing"
                return self.tcp_seg(
                    s["lport"],
                    s["peer"][1],
                    s["sndNxt"],
                    s["rcvNxt"],
                    ACK,
                    2048 - len(s["rx"]),
                    self.LOCAL,
                    s["peer"][0],
                )
            if s["state"] == "finWait2":
                rep = self.tcp_seg(
                    s["lport"],
                    s["peer"][1],
                    s["sndNxt"],
                    s["rcvNxt"],
                    ACK,
                    2048 - len(s["rx"]),
                    self.LOCAL,
                    s["peer"][0],
                )
                self._enter_time_wait(idx, ms)
                return rep
        if (
            (flags & FIN)
            and ((seq + len(data) + 1) & 0xFFFFFFFF) == s["rcvNxt"]
            and s["state"] in ("closing", "lastAck")
        ):
            return self.tcp_seg(
                s["lport"],
                s["peer"][1],
                s["sndNxt"],
                s["rcvNxt"],
                ACK,
                2048 - len(s["rx"]),
                self.LOCAL,
                s["peer"][0],
            )
        return None

    def _window_may_advance(self, s, seq, ack, win, has_fin):
        # RFC 793 3.9, mirroring windowMayAdvance in socket.d (ticket
        # deffa899f5). A SYN-RECEIVED slot takes every window without
        # a FIN; otherwise the segment must pass the wl1/wl2 image.
        if s["state"] == "synRcvd" and not has_fin:
            return True
        if not s["sndWlValid"]:
            return True
        w1 = s["sndWl1"]
        if seq_gt(seq, w1):
            return True
        if seq != w1:
            return False
        w2 = s["sndWl2"]
        return seq_gt(ack, w2) or (ack == w2 and win > s["sndWnd"])

    def _advance_ack(self, s, ack, ms):
        if not (
            s["sndUna"] < ack <= s["sndNxt"]
            or (s["sndNxt"] < s["sndUna"] and ack > s["sndUna"])
        ):
            return
        delta = (ack - s["sndUna"]) & 0xFFFFFFFF
        acked = delta
        if not s["synAcked"]:
            acked = delta - 1  # the SYN octet occupies one number
            s["synAcked"] = True
        acked = min(acked, s["txSent"])
        s["tx"] = s["tx"][acked:]
        s["txSent"] -= acked
        s["sndUna"] = ack
        # RFC 6298: a full ack stops the RTO timer, a partial ack
        # restarts it at the current shift (pinned advanceAck).
        if s["sndUna"] == s["sndNxt"]:
            s["rexmt"] = None
        elif s["rexmt"] is not None:
            s["rexmt"]["deadline"] = ms + self._rto(
                s["rexmt"]["shift"], s["rexmt"]["mode"]
            )
        if s["synAcked"] and s["state"] == "synRcvd":
            s["state"] = "established"

    def ingest_tcp(
        self, ms, sp, dp, seq, ack, flags, wnd, payload=b"", opts=b"", note=None
    ):
        seg = self.tcp_seg(
            sp, dp, seq, ack, flags, wnd, self.PEER, self.LOCAL, payload, opts
        )
        frame = self.peer_frame(6, seg)
        if note:
            self.lines.append(f"# {note}")
        self.c("ingest", ms, hexs(frame))
        rep = self.on_tcp(ms, seg)
        if rep is not None:
            self.emit(rep, 6)
        else:
            self.out_none()

    def ingest_udp(self, ms, sp, dp, payload, zero_csum=False, ipid=9001, note=None):
        seg = self.udp_seg(sp, dp, payload, self.PEER, self.LOCAL)
        if zero_csum:
            seg = seg[:6] + b"\x00\x00" + seg[8:]
        frame = self.peer_frame(17, seg, ipid)
        if note:
            self.lines.append(f"# {note}")
        self.c("ingest", ms, hexs(frame))
        total = 20 + len(seg)
        idx = None
        for i, e in enumerate(self.udp_end):
            if e is not None and e[0] == dp:
                idx = i
                break
        if idx is not None:
            self.udp_end[idx][1].append((self.PEER, sp, payload))
            self.out_none()
            return
        # No bound slot: RFC 792 type 3 code 3, quoting header + 64 bits
        # (pinned quote rule in icmp.d), sent per RFC 1122 to unicast only.
        ip_packet = frame[14 : 14 + total]
        quote = ip_packet[: 20 + 8]
        icmp = struct.pack("!BBH4s", 3, 3, 0, b"\x00\x00\x00\x00") + quote
        c = checksum(icmp)
        icmp = icmp[:2] + struct.pack("!H", c) + icmp[4:]
        self.emit(icmp, 1)


def header(comment, *notes):
    return [
        f"# Pinned packet trace: {comment}",
        *[f"# {n[2:] if n.startswith('# ') else n}" for n in notes],
        "# Generated by tools/reference/pktref.py. The expected 'out' bytes",
        "# come from RFC 793/768/792/1071 arithmetic plus constants pinned",
        "# in the D sources (see the tool header). The D harness replays",
        "# this file through netkraft.posix.socket; it never generated it.",
    ]


def scenario_tcp_wire():
    lines = header(
        "TCP passive open, bidirectional transfer, and orderly close, then"
        " an active open with a full exchange and a peer-close absorbed by"
        " the closed-quad ghost.",
        "# Direction tags: 'ingest' frames travel peer->host; each 'out' is",
        "# the byte-exact host->peer frame the sequencer must emit at that",
        "# step. The virtual clock advances only through the ms column.",
    )
    lines += [
        "host 10.0.2.15 255.255.255.0 10.0.2.2 52:54:00:12:34:56",
        "seed 10.0.2.2 52:54:00:aa:bb:cc",
    ]
    r = Ref(lines)
    lines.append("")
    lines.append(
        "# -- active open: connect sends SYN from iss 2000 (pinned"
        " counter) and port 49152."
    )
    fd = r.socket("stream")
    r.connect(fd, "10.0.2.2", 8099, 100)
    r.port(fd, 49152)
    r.state(fd, "synSent")
    r.ready(fd, 0)
    lines.append("")
    lines.append(
        "# Peer SYN,ACK (ISN 40000, window 16384) completes the"
        " handshake; RFC 793 sends the final ACK."
    )
    r.ingest_tcp(110, 8099, 49152, 40000, 2001, SYN | ACK, 16384)
    r.state(fd, "established")
    r.ready(fd, 2)
    lines.append("")
    lines.append(
        "# Request flows; the peer acknowledges it and answers with five data octets."
    )
    r.send(fd, b"req", 120, '"req"')
    r.ingest_tcp(130, 8099, 49152, 40001, 2004, ACK, 16384)
    r.ingest_tcp(140, 8099, 49152, 40001, 2004, PSH | ACK, 16384, b"resp!")
    r.ready(fd, 3)
    r.recv(fd, 5, '"resp!"')
    r.ready(fd, 2)
    r.recv_would_block(fd)
    lines.append("")
    lines.append(
        "# Orderly close from our side: FIN consumes one sequence number."
        " FIN_WAIT_1 -> FIN_WAIT_2 -> TIME_WAIT frees the descriptor"
        " and its rings on the peer FIN,ACK."
    )
    r.close(fd, 150)
    r.opened(fd, 0)
    r.ingest_tcp(160, 8099, 49152, 40006, 2005, ACK, 16384)
    r.ingest_tcp(170, 8099, 49152, 40006, 2005, FIN | ACK, 16384)
    lines.append("")
    lines.append(
        "# -- passive open: a listener on 8080, a peer SYN opens"
        " the child (early-accept BSD model)."
    )
    srv = r.socket("stream")
    r.bind(srv, "10.0.2.15", 8080)
    r.port(srv, 8080)
    r.listen(srv, 4)
    r.state(srv, "listen")
    r.backlog(srv, 0)
    r.ready(srv, 0)
    lines.append("")
    lines.append(
        "# SYN (ISN 700000) answers SYN,ACK from child iss 3000"
        " (the pinned counter took 2000 for the active open),"
        " with the MSS option."
    )
    r.ingest_tcp(200, 31337, 8080, 700000, 0, SYN, 16384, opts=b"")
    r.backlog(srv, 1)
    r.ready(srv, 1)
    r.accept(srv, 9, "10.0.2.2", 31337)
    r.backlog(srv, 0)
    r.accept_would_block(srv)
    r.state(9, "synRcvd")
    lines.append("")
    lines.append(
        "# Final ACK promotes the child to ESTABLISHED; the server"
        " answers in two segments."
    )
    r.ingest_tcp(210, 31337, 8080, 700001, 3001, ACK, 16384)
    r.state(9, "established")
    r.ready(9, 2)
    r.send(9, b"answer", 220, '"answer"')
    r.ingest_tcp(230, 31337, 8080, 700001, 3007, ACK, 16384)
    r.send(9, b"bye", 235, '"bye"')
    r.ingest_tcp(240, 31337, 8080, 700001, 3010, ACK, 16384)
    lines.append("")
    lines.append(
        "# Peer FIN: ACK, EOF at recv, then our FIN closes; LAST_ACK"
        " absorbs the final peer ACK."
    )
    r.ingest_tcp(250, 31337, 8080, 700001, 3010, FIN | ACK, 16384)
    r.state(9, "closeWait")
    r.eof(9, 1)
    # CLOSE_WAIT is readable at EOF and remains writable until local FIN.
    r.ready(9, 3)
    r.recv_eof(9)
    r.close(9, 260)
    r.opened(9, 0)
    r.ingest_tcp(270, 31337, 8080, 700002, 3011, ACK, 16384)
    return "\n".join(lines) + "\n"


def scenario_udp_wire():
    lines = header(
        "UDP request/response round trip, a connected dgram send, the ICMP"
        " Port Unreachable answer to a closed port, and acceptance of a"
        " zero-checksum datagram (RFC 768 makes the checksum optional).",
        "# Direction tags: 'ingest' frames travel peer->host; each 'out' is",
        "# the byte-exact host->peer frame. The client socket implicitly",
        "# binds ephemeral port 49152 (pinned range, RFC 6335).",
    )
    lines += [
        "host 10.0.2.15 255.255.255.0 10.0.2.2 52:54:00:12:34:56",
        "seed 10.0.2.2 52:54:00:aa:bb:cc",
    ]
    r = Ref(lines)
    lines.append("")
    lines.append("# Server bound to port 7: writable, empty.")
    srv = r.socket("dgram")
    r.bind(srv, "10.0.2.15", 7)
    r.port(srv, 7)
    r.ready(srv, 2)
    r.recv_would_block(srv)
    lines.append("")
    lines.append(
        "# Client request: implicit bind takes 49152; RFC 768"
        " header and pseudo-header checksum go on the wire."
    )
    cli = r.socket("dgram")
    r.sendto(cli, "10.0.2.2", 53, b"dns?", 10, '"dns?"')
    r.port(cli, 49152)
    lines.append("")
    lines.append(
        "# The reply demultiplexes to the client slot; recvfrom"
        " reports the peer source."
    )
    r.ingest_udp(20, 53, 49152, b"DNS!")
    r.ready(cli, 3)
    r.recv(cli, 4, '"DNS!"', src="10.0.2.2", sport=53)
    r.ready(cli, 2)
    lines.append("")
    lines.append(
        "# A connected dgram socket sends without an address."
        " connect(2) on UDP emits no frame."
    )
    r.connect_udp(cli, "10.0.2.2", 53, 30)
    r.send(cli, b"again", 31, '"again"')
    lines.append("")
    lines.append(
        "# A datagram to port 9 (no bound slot) draws an ICMP"
        " Destination Unreachable type 3 code 3 quoting 28 bytes"
        " of the original packet (pinned quote rule, RFC 792)."
    )
    r.ingest_udp(40, 53, 9, b"x", ipid=9100)
    lines.append("")
    lines.append(
        "# A zero checksum field means 'not computed' and is"
        " accepted unverified (RFC 768)."
    )
    r.ingest_udp(50, 53, 7, b"raw", zero_csum=True, ipid=9200)
    r.ready(srv, 3)
    r.recv(srv, 3, '"raw"', src="10.0.2.2", sport=53)
    r.close(cli, 60)
    r.opened(cli, 0)
    r.close(srv, 61)
    r.opened(srv, 0)
    return "\n".join(lines) + "\n"


def scenario_tcp_rst():
    lines = header(
        "TCP reset paths: RST aborts an established connection and a"
        " connect attempt, close during SYN-SENT emits RST, and segments"
        " that match no connection draw a RST whose seq and ack fields"
        " answer the sender, while RST itself is never answered"
        " (RFC 793 Section 3.4, ticket a88e963834).",
        "# Direction tags: 'ingest' frames travel peer->host; each 'out' is",
        "# the byte-exact host->peer frame. Soft errors surface through",
        "# softerr, ready (READABLE|ERROR), and recv.",
    )
    lines += [
        "host 10.0.2.15 255.255.255.0 10.0.2.2 52:54:00:12:34:56",
        "seed 10.0.2.2 52:54:00:aa:bb:cc",
    ]
    r = Ref(lines)
    lines.append("")
    lines.append("# Listener on port 80; a peer SYN opens the child.")
    srv = r.socket("stream")
    r.bind(srv, "10.0.2.15", 80)
    r.listen(srv, 2)
    r.ingest_tcp(10, 30000, 80, 1000, 0, SYN, 16384)
    r.accept(srv, 9, "10.0.2.2", 30000)
    r.ingest_tcp(20, 30000, 80, 1001, 2001, ACK, 16384)
    r.state(9, "established")
    lines.append("")
    lines.append(
        "# RST from the peer: the connection is gone. The soft"
        " error reads back through recv; the close itself emits"
        " no frame and arms the quad ghost."
    )
    r.ingest_tcp(30, 30000, 80, 1001, 2001, RST | ACK, 16384)
    r.softerr(9, "connReset")
    r.ready(9, 5)
    r.state(9, "closed")
    r.recv_err(9, "connReset")
    r.close(9, 40)
    r.opened(9, 0)
    lines.append("")
    lines.append(
        "# A late duplicate RST at the live listener is dropped:"
        " RFC 793 never answers a reset."
    )
    r.ingest_tcp(50, 30000, 80, 1001, 2001, RST | ACK, 16384)
    lines.append("")
    lines.append(
        "# Connect refused: a bare RST answer to our SYN latches"
        " connRefused (SYN-SENT arm)."
    )
    cli = r.socket("stream")
    r.connect(cli, "10.0.2.2", 9, 60)
    r.state(9, "synSent")
    r.port(9, 49152)
    r.ingest_tcp(70, 9, 49152, 0, 0, RST, 16384)
    r.softerr(9, "connRefused")
    r.ready(9, 5)
    r.recv_err(9, "connRefused")
    r.close(9, 75)
    r.opened(9, 0)
    lines.append("")
    lines.append(
        "# Unsolicited segments at port 8099 (no slot, no"
        " listener, no ghost) draw RSTs whose fields answer the"
        " sender (RFC 793 Section 3.4, RFC 9293 Section 3.10.7.1,"
        " ticket a88e963834): a bare SYN gets RST,ACK at ack"
        " SEQ+1, the ack its SYN,ACK would have used, so a peer"
        " in SYN-SENT accepts it; a bare FIN also occupies one"
        " number; the wrap probe crosses the sequence ceiling;"
        " an ACK is echoed into the RST seq field."
    )
    r.ingest_tcp(80, 7, 8099, 50000, 0, SYN, 16384)
    r.ingest_tcp(85, 7, 8099, 65534, 0, FIN, 16384)
    r.ingest_tcp(88, 7, 8099, 0xFFFFFFFE, 0, SYN, 16384)
    r.ingest_tcp(90, 7, 8099, 60000, 12345, ACK, 16384)
    lines.append("")
    lines.append(
        "# Abort mid-handshake: close in SYN-SENT sends RST at"
        " snd_nxt (the descriptor cannot complete a handshake it"
        " is abandoning)."
    )
    cli2 = r.socket("stream")
    r.connect(cli2, "10.0.2.2", 77, 100)
    r.state(9, "synSent")
    r.close(cli2, 110)
    r.opened(9, 0)
    lines.append("")
    lines.append(
        "# A non-SYN segment at a live listener draws the"
        " listener-arm RST at the echoed ACK (the same"
        " closed-port rule); its own RST is dropped."
    )
    r.ingest_tcp(120, 30000, 80, 1, 1, ACK, 16384)
    r.ingest_tcp(130, 30000, 80, 1, 1, RST, 16384)
    return "\n".join(lines) + "\n"


def scenario_tcp_rexmt():
    lines = header(
        "TCP packet-loss recovery on the shim timer clock (ticket"
        " 30c78c23e2): a lost SYN retransmits with the pinned BSD"
        " backoff until the late SYN,ACK lands, and lost data"
        " retransmits until the recovering ACK stops the RTO timer.",
        "# Direction tags: 'ingest' frames travel peer->host; each 'out' is",
        "# the byte-exact host->peer frame. 'tick <ms> <fired>' advances",
        "# the timer clock; RTO deadlines follow the pinned arithmetic",
        "# (RTO base 1000 ms: the RFC 6298 initial value for unmeasured",
        "# srtt (ticket 8da92f8137), times exponential BSD multipliers",
        "# 1, 2, 4, ...).",
    )
    lines += [
        "host 10.0.2.15 255.255.255.0 10.0.2.2 52:54:00:12:34:56",
        "seed 10.0.2.2 52:54:00:aa:bb:cc",
    ]
    r = Ref(lines)
    lines.append("")
    lines.append(
        "# -- SYN loss: connect at 1000 arms the RTO at 1000 + 1000 * 1 = 2000."
    )
    fd = r.socket("stream")
    r.connect(fd, "10.0.2.2", 8099, 1000)
    r.state(fd, "synSent")
    r.tick(6999)
    lines.append("")
    lines.append(
        "# The tick jump delivers the 2000 ms fire; the shift backs off"
        " to 1 and the timer rearms for the next 1000 ms step."
    )
    r.tick(7000)
    r.state(fd, "synSent")
    r.tick(16000)
    lines.append("")
    lines.append(
        "# The late SYN,ACK completes the handshake and stops the RTO timer (full ack)."
    )
    r.ingest_tcp(16500, 8099, 49152, 40000, 2001, SYN | ACK, 16384)
    r.state(fd, "established")
    r.softerr(fd, "ok")
    r.tick(28000)
    lines.append("")
    lines.append(
        "# -- Data loss: the ACK never arrives; the RTO at 17600 fires on"
        " the tick to 22600 and the re-arm at 24600 on the tick to 31600."
    )
    r.send(fd, b"hi", 16600, '"hi"')
    r.tick(22600)
    r.tick(31600)
    r.state(fd, "established")
    lines.append("")
    lines.append(
        "# The recovering ACK stops the timer; the orderly close"
        " follows, and the ghost absorbs the peer ACK."
    )
    r.ingest_tcp(32000, 8099, 49152, 40001, 2003, ACK, 16384)
    r.tick(40000)
    r.close(fd, 40100)
    r.opened(fd, 0)
    r.ingest_tcp(40200, 8099, 49152, 40006, 2005, ACK, 16384)
    return "\n".join(lines) + "\n"


def scenario_tcp_persist():
    lines = header(
        "TCP zero-window persist probing on the shim timer clock"
        " (ticket 30c78c23e2): a closed peer window parks queued bytes",
        "# and the persist timer probes with bare ACKs, doubling its",
        "# interval (6000, 12000, 24000, 48000 ms, capped at 64000).",
        "# An open window clears the timer and flushes the queued bytes.",
    )
    lines += [
        "host 10.0.2.15 255.255.255.0 10.0.2.2 52:54:00:12:34:56",
        "seed 10.0.2.2 52:54:00:aa:bb:cc",
    ]
    r = Ref(lines)
    lines.append("")
    lines.append(
        "# Handshake at 500. The SYN,ACK already advertises window 0:"
        " a duplicate ACK with a smaller window carries no reliable"
        " progress, so only the first window image can close the"
        " window (ticket deffa899f5)."
    )
    fd = r.socket("stream")
    r.connect(fd, "10.0.2.2", 7, 500)
    r.ingest_tcp(510, 7, 49152, 9000, 2001, SYN | ACK, 0)
    r.state(fd, "established")
    lines.append("")
    lines.append(
        "# Five octets buffer in the ring: the zero window leaves"
        " nothing on the wire, and the persist timer arms at 6700."
    )
    r.send(fd, b"stuck", 700, '"stuck"')
    r.ready(fd, 2)
    r.tick(6699)
    r.tick(6700)
    r.tick(18700)
    r.tick(42700)
    r.tick(90700)
    lines.append("")
    lines.append(
        "# The peer reopens the window (8192): the persist timer"
        " stops and the queued bytes flush with this ACK; the data"
        " send arms the RTO one RFC initial step later (ticket"
        " 8da92f8137)."
    )
    r.ingest_tcp(95000, 7, 49152, 9001, 2001, ACK, 8192)
    r.ingest_tcp(95100, 7, 49152, 9001, 2006, ACK, 8192)
    r.tick(101000)
    r.close(fd, 95200)
    r.opened(fd, 0)
    return "\n".join(lines) + "\n"


def scenario_tcp_keepalive():
    lines = header(
        "TCP keep-alive expiry on the shim timer clock (ticket"
        " 30c78c23e2): an idle established descriptor probes every"
        " 75000 ms after the last peer segment; one answer resets the"
        " probe count; eight unanswered probes then a ninth expiry"
        " drops the connection with a latched SocketError.timeout.",
        "# Direction tags: 'ingest' frames travel peer->host; each 'out' is",
        "# the byte-exact host->peer frame. A keep-alive probe is a bare",
        "# ACK at snd_nxt/rcv_nxt; the drop arm writes no frame.",
    )
    lines += [
        "host 10.0.2.15 255.255.255.0 10.0.2.2 52:54:00:12:34:56",
        "seed 10.0.2.2 52:54:00:aa:bb:cc",
    ]
    r = Ref(lines)
    lines.append("")
    lines.append(
        "# Handshake at 1010 restarts the idle clock: the first"
        " probe is due at 1010 + 75000 = 76010."
    )
    fd = r.socket("stream")
    r.connect(fd, "10.0.2.2", 7, 1000)
    r.ingest_tcp(1010, 7, 49152, 40000, 2001, SYN | ACK, 16384)
    r.state(fd, "established")
    r.tick(40000)
    r.tick(76010)
    lines.append("")
    lines.append(
        "# The peer answers the second probe's deadline: the"
        " answer resets the probe count and restarts the idle"
        " clock at 226010, so the same-ms tick no longer fires."
    )
    r.tick(151010)
    r.ingest_tcp(151010, 7, 49152, 40001, 2001, ACK, 16384)
    r.tick(151010)
    r.softerr(fd, "ok")
    lines.append("")
    lines.append(
        "# Silence: probes 1..8 at every 75000 ms deadline."
        " The ARP entry ages at 300 s (pinned TTL), so the trace"
        " re-seeds it before deadlines past the age."
    )
    r.tick(226010)
    r.seed(r.PEER, r.PEER_MAC, 301010)
    r.tick(301010)
    r.tick(376010)
    r.tick(451010)
    r.tick(526010)
    r.seed(r.PEER, r.PEER_MAC, 601010)
    r.tick(601010)
    r.tick(676010)
    r.tick(751010)
    lines.append("")
    lines.append(
        "# Ninth expiry: nine is past the eight-probe cap, so"
        " the connection dies with a latched timeout and no"
        " frame. recv reports the timeout until close."
    )
    r.tick(826010)
    r.softerr(fd, "timeout")
    r.ready(fd, 5)
    r.state(fd, "closed")
    r.recv_err(fd, "timeout")
    r.opened(fd, 1)
    r.close(fd, 826200)
    r.opened(fd, 0)
    return "\n".join(lines) + "\n"


def scenario_tcp_timewait():
    lines = header(
        "TCP 2MSL TIME_WAIT table and simultaneous close: FIN_WAIT_2 to"
        " TIME_WAIT, retransmitted FIN re-ACK with window 0 and 2MSL"
        " refresh, out-of-window re-ACK, RFC 1337 RST ignore, RFC 1122"
        " SYN reuse on a listener, FIN_WAIT_1 to CLOSING to TIME_WAIT,"
        " and 2MSL timer expiry via tickTimers.",
        "# Direction tags: 'ingest' frames travel peer->host; each 'out' is",
        "# the byte-exact host->peer frame. 2MSL is 60000 ms (TCPTV_2MSL_TICKS).",
    )
    lines += [
        "host 10.0.2.15 255.255.255.0 10.0.2.2 52:54:00:12:34:56",
        "seed 10.0.2.2 52:54:00:aa:bb:cc",
    ]
    r = Ref(lines)
    lines.append("")
    lines.append("# Passive open on port 8080; establish connection on fd 9.")
    srv = r.socket("stream")
    r.bind(srv, "10.0.2.15", 8080)
    r.listen(srv, 4)
    r.ingest_tcp(100, 31337, 8080, 700000, 0, SYN, 16384)
    r.accept(srv, 9, "10.0.2.2", 31337)
    r.ingest_tcp(110, 31337, 8080, 700001, 2001, ACK, 16384)
    r.state(9, "established")
    lines.append("")
    lines.append(
        "# Active close enters FIN_WAIT_1, peer ACK moves to FIN_WAIT_2,"
        " peer FIN moves to TIME_WAIT and frees fd 9."
    )
    r.close(9, 200)
    r.opened(9, 0)
    r.ingest_tcp(210, 31337, 8080, 700001, 2002, ACK, 16384)
    r.ingest_tcp(220, 31337, 8080, 700001, 2002, FIN | ACK, 16384)
    lines.append("")
    lines.append(
        "# Retransmitted FIN and out-of-window segment draw pure ACKs"
        " (win 0) and refresh 2MSL."
    )
    r.ingest_tcp(30000, 31337, 8080, 700001, 2002, FIN | ACK, 16384)
    r.ingest_tcp(31000, 31337, 8080, 700010, 2002, ACK, 16384)
    lines.append("")
    lines.append(
        "# RFC 1337: RST in TIME_WAIT is ignored; a follow-up FIN still gets re-ACKed."
    )
    r.ingest_tcp(32000, 31337, 8080, 700002, 2002, RST | ACK, 16384)
    r.ingest_tcp(32001, 31337, 8080, 700001, 2002, FIN | ACK, 16384)
    lines.append("")
    lines.append(
        "# RFC 1122: valid new SYN (seq > rcvNxt) expires TIME_WAIT and"
        " opens a fresh child on the listener."
    )
    r.ingest_tcp(33000, 31337, 8080, 800000, 0, SYN, 16384)
    r.accept(srv, 9, "10.0.2.2", 31337)
    r.ingest_tcp(33010, 31337, 8080, 800001, 3001, ACK, 16384)
    r.state(9, "established")
    lines.append("")
    lines.append(
        "# Simultaneous close: FIN_WAIT_1 receives peer FIN without our"
        " FIN acked -> CLOSING, then final ACK -> TIME_WAIT."
    )
    r.close(9, 34000)
    r.opened(9, 0)
    r.ingest_tcp(34010, 31337, 8080, 800001, 3001, FIN | ACK, 16384)
    r.ingest_tcp(34020, 31337, 8080, 800002, 3002, ACK, 16384)
    lines.append("")
    lines.append(
        "# Before 2MSL expiry (94019 < 94020), retransmitted FIN still"
        " re-ACKs and refreshes to 154019; after expiry, tickTimers"
        " sweeps silently and a non-SYN hits the listener RST."
    )
    r.tick(94019)
    r.ingest_tcp(94019, 31337, 8080, 800001, 3002, FIN | ACK, 16384)
    r.tick(154019)
    r.ingest_tcp(154020, 31337, 8080, 800002, 3002, ACK, 16384)
    return "\n".join(lines) + "\n"


SCENARIOS = {
    "tcp_wire.pkt": scenario_tcp_wire,
    "tcp_rst.pkt": scenario_tcp_rst,
    "tcp_rexmt.pkt": scenario_tcp_rexmt,
    "tcp_persist.pkt": scenario_tcp_persist,
    "tcp_keepalive.pkt": scenario_tcp_keepalive,
    "tcp_timewait.pkt": scenario_tcp_timewait,
    "udp_wire.pkt": scenario_udp_wire,
}


def main(argv):
    if argv and argv[0] == "--check":
        bad = 0
        for name, fn in sorted(SCENARIOS.items()):
            want = fn()
            path = PACKETS / name
            got = path.read_text() if path.exists() else ""
            if got != want:
                print(f"OUT OF DATE: {path}")
                for line in difflib.unified_diff(
                    got.splitlines(),
                    want.splitlines(),
                    fromfile=str(path),
                    tofile="expected",
                    lineterm="",
                ):
                    print(line)
                bad += 1
            else:
                print(f"ok {path}")
        return 1 if bad else 0
    if argv and argv[0] == "emit":
        for name, fn in sorted(SCENARIOS.items()):
            sys.stdout.write(fn())
        return 0
    if argv and argv[0] == "write":
        for name, fn in sorted(SCENARIOS.items()):
            path = PACKETS / name
            path.write_text(fn(), encoding="utf-8")
            print(f"wrote {path}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
