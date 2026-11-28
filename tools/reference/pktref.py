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
                RST, except RST itself (Section 3.4, "do not respond to
                a reset with a reset").
  RFC 768  UDP: 8-byte header; checksum over the IPv4 pseudo-header,
                transmitted as 0xFFFF when the computed value is zero.
                A zero checksum field means "not computed" and is legal.
  RFC 792  ICMP Destination Unreachable type 3 code 3: quote the
                original internet header plus its first 64 bits.
  RFC 1122 Port errors answer unicast datagrams to a local address only.
  RFC 1071 The Internet checksum, padded right at an odd length.
  RFC 6335 Private-use ports 49152..65535 for ephemeral binds.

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
                      field = RX ring free bytes; RST reply seq = the
                      peer ACK field when set, else 0.
  net/ipv4/dispatch.d  ip id counter starts at 1 and steps by 1 per
                      emitted IPv4 frame; DF set on routed sends; TTL 64.
  net/udp/endpoint.d  UDP ephemeral base 49152.
  net/wire/checksum.d  a UDP zero checksum maps to 0xFFFF.
  net/ipv4/icmp.d     error quote length = original IHL + 8 bytes.
  net/wire/headers.d  flag and protocol byte values, header lengths.

Emitted format (the D reader in tests/netkraft/packet_replay.d):
  host <ip> <netmask> <gw> <mac>    interface setup, once before steps
  seed <ip> <mac>                   pre-resolved ARP entry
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
  python3 tools/reference/pktref.py --check  # committed traces are exact
"""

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
DISPATCH_SRC = read(SRC / "net" / "ipv4" / "dispatch.d")
UDP_SRC = read(SRC / "net" / "udp" / "endpoint.d")
ICMP_SRC = read(SRC / "net" / "ipv4" / "icmp.d")
WIRE_SRC = read(SRC / "net" / "wire" / "headers.d")
CSUM_SRC = read(SRC / "net" / "wire" / "checksum.d")


def must(text, pattern, why):
    if not re.search(pattern, text):
        sys.exit(f"pin check failed: {why} (pattern {pattern!r} not found)")


# ---------------------------------------------------------------------------
# Source pin checks: every constant used below must appear in the D source
# ---------------------------------------------------------------------------

must(SOCKET_SRC, r"private uint issCounter = 1000;", "iss counter base 1000")
must(SOCKET_SRC, r"issCounter \+= 1000;", "iss counter step 1000")
must(SOCKET_SRC, r"POSIX_TCP_EPHEMERAL_FIRST = 49152;", "TCP ephemeral base")
must(SOCKET_SRC, r"POSIX_TX_RING_BYTES = 2048;", "TX ring 2048")
must(SOCKET_SRC, r"POSIX_RX_RING_BYTES = 2048;", "RX ring 2048")
must(SOCKET_SRC, r"POSIX_TCP_MSS = 1460;", "MSS 1460")
must(SOCKET_SRC, r"seg\[len \+ 0\] = 2; // MSS option", "MSS option kind 2")
must(SOCKET_SRC, r"seg\[len \+ 1\] = 4;", "MSS option length 4")
must(
    SOCKET_SRC,
    r"cast\(ushort\)\(POSIX_RX_RING_BYTES - s\.rxCount\)",
    "window field = RX ring free bytes",
)
must(
    SOCKET_SRC, r"th\.isAck\(\) \? th\.ackNum\(\) : 0", "RST reply seq = peer ack or 0"
)
must(DISPATCH_SRC, r"ushort nextIpId = 1;", "ip id starts at 1")
must(DISPATCH_SRC, r"nextIpId \+= 1;", "ip id steps by 1")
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


def ip_bytes(text):
    return bytes(int(p) for p in text.split("."))


def mac_bytes(text):
    return bytes(int(p, 16) for p in text.split(":"))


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
        self.ip_id = 1  # pinned: dispatch.d starts at 1
        self.iss = 1000  # pinned: socket.d counter base
        self.tcp_eph = 49152  # pinned: RFC 6335 private-use base
        self.udp_eph = 49152
        self.tcp = [None] * 8  # fd 8..15 == base 8 (pinned layout)
        self.udp = [None] * 8  # fd 0..7
        self.udp_end = [None] * 8  # endpoint slots: (port, queue)
        self.tcp_ghost = [None] * 8
        self.udp_ghost = None  # unused by the corpus

    # -- frame construction ------------------------------------------------

    def frame(self, dst_mac, proto, seg):
        """Ethernet + IPv4 wrapper. The IPv4 id counter steps per frame
        (pinned dispatch.d rule); DF and TTL 64 are pinned there too."""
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
        self.ip_id += 1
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
            "endSlot": None,
            "udpPeer": None,
            "iss": 0,
        }
        self.tcp_ghost[idx] = None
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
        p = self.tcp_eph
        self.tcp_eph += 1
        return p

    def connect(self, fd, ip, port, ms):
        s = self.slot(fd)
        self.tcp_ghost[fd - 8] = None  # reuse clears the ghost (pinned)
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
        inflight = s["sndNxt"] - s["sndUna"] - (0 if s["synAcked"] else 1)
        room = max(s["sndWnd"] - inflight, 0)
        m = min(len(s["tx"]) - s["txSent"], 1460, room)  # pinned MSS cap
        seg = None
        if m > 0:
            chunk = bytes(s["tx"][s["txSent"] : s["txSent"] + m])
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
            s["sndNxt"] = (s["sndNxt"] + m) & 0xFFFFFFFF
            s["txSent"] += m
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
        if s["hasPeer"]:
            self.tcp_ghost[idx] = (s["lport"], s["peer"])
        self.tcp[idx] = None
        if seg:
            self.emit(seg, 6)
        else:
            self.out_none()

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

        midx = lidx = None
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
            for i, s in enumerate(self.tcp):
                if s is not None and s["state"] == "listen" and s["lport"] == dp:
                    lidx = i
                    break
        if midx is None and lidx is None:
            if flags & RST:
                return None  # RFC 793: never answer a reset with a reset
            for g in self.tcp_ghost:
                if g is not None and g == (dp, (self.PEER, sp)):
                    return None  # closed quad: drop instead of reset
            seqv = ack if flags & ACK else 0  # pinned RST seq rule
            return self.tcp_seg(dp, sp, seqv, 0, RST, 0, self.LOCAL, self.PEER)

        idx = midx if midx is not None else lidx
        s = self.tcp[idx]

        if flags & RST:
            if lidx is None and s["state"] not in ("closed", "listen"):
                s["soft"] = "connRefused" if s["state"] == "synSent" else "closed"
                s["state"] = "closed"
                s["rx"] = bytearray()
                s["tx"] = bytearray()
                s["txSent"] = 0
            return None

        if lidx is not None:
            if not flags & SYN:
                return self.tcp_seg(dp, sp, 0, 0, RST, 0, self.LOCAL, self.PEER)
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
            }
            child["sndUna"] = child["iss"]
            child["sndNxt"] = (child["iss"] + 1) & 0xFFFFFFFF
            self.tcp[cidx] = child
            self.tcp_ghost[cidx] = None
            s["backlog"].append(cidx)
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

        if s["state"] == "synSent" and (flags & SYN) and (flags & ACK):
            if ack != (s["sndUna"] + 1) & 0xFFFFFFFF:
                return None
            s["rcvNxt"] = (seq + 1) & 0xFFFFFFFF
            s["sndWnd"] = wnd
            s["synAcked"] = True
            s["sndUna"] = ack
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
            self._advance_ack(s, ack)
            if ack == s["sndNxt"]:
                s["sndWnd"] = wnd
            if s["finSent"] and ack == s["sndNxt"]:
                if s["state"] == "lastAck":
                    self.tcp_ghost[idx] = (s["lport"], s["peer"])
                    self.tcp[idx] = None
                elif s["state"] == "finWait1":
                    s["state"] = "finWait2"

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
            s["rx"] += take
            s["rcvNxt"] = (s["rcvNxt"] + len(take)) & 0xFFFFFFFF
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
            if s["state"] in ("finWait1", "finWait2"):
                self.tcp_ghost[idx] = (s["lport"], s["peer"])
                self.tcp[idx] = None
                return self.tcp_seg(0, 0, 0, 0, ACK, 0, self.LOCAL, self.PEER)
        return None

    def _advance_ack(self, s, ack):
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
        "# Orderly close from our side: FIN consumes one sequence"
        " number. The descriptor frees and the quad ghost absorbs"
        " the peer ACK and FIN (no 2MSL in this layer)."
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
        "# Peer FIN: ACK, EOF at recv, then our FIN closes; the"
        " final peer ACK hits the ghost."
    )
    r.ingest_tcp(250, 31337, 8080, 700001, 3010, FIN | ACK, 16384)
    r.state(9, "closeWait")
    r.eof(9, 1)
    # READABLE (EOF) only: this layer reports send as closed once the
    # peer FIN arrived, so WRITABLE stays clear in CLOSE-WAIT.
    r.ready(9, 1)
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
        " that match no connection draw a RST, while RST itself is never"
        " answered (RFC 793 Section 3.4).",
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
    r.softerr(9, "closed")
    r.ready(9, 5)
    r.state(9, "closed")
    r.recv_err(9, "closed")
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
        " listener, no ghost) draw RSTs: a bare SYN is answered"
        " with seq 0, an ACK is echoed into the RST seq field"
        " (pinned rule, RFC 793 Section 3.4)."
    )
    r.ingest_tcp(80, 7, 8099, 50000, 0, SYN, 16384)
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
        " listener-arm RST (seq 0); its own RST is dropped."
    )
    r.ingest_tcp(120, 30000, 80, 1, 1, ACK, 16384)
    r.ingest_tcp(130, 30000, 80, 1, 1, RST, 16384)
    return "\n".join(lines) + "\n"


SCENARIOS = {
    "tcp_wire.pkt": scenario_tcp_wire,
    "tcp_rst.pkt": scenario_tcp_rst,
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
                bad += 1
            else:
                print(f"ok {path}")
        return 1 if bad else 0
    if argv and argv[0] == "emit":
        for name, fn in sorted(SCENARIOS.items()):
            sys.stdout.write(fn())
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
