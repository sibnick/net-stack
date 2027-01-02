/// POSIX socket shim integration tests (ticket cf2dc557f0). Every test
/// drives real frames through Ipv4Stack loopback: socket, bind,
/// listen, accept, connect, send, and recv round trips for UDP and
/// TCP; non-blocking wouldBlock paths; readiness transitions; the
/// accept backlog; close semantics; and the retransmit, persist, and
/// keep-alive timer clock (ticket 30c78c23e2).
module netkraft.posix_shims;

import netkraft.net.ipv4.arp : buildArpRequest;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.meta.config : CongestionAlgo, RuntimeLimits, SocketLimits, TestLimits;
import netkraft.net.classify : PolicyState, generateTfoCookieDefault,
    tfoCookieToBytes, tfoCookieFromBytes;
import netkraft.net.flow_table : FlowTuple;
import netkraft.net.tcp.endpoint : TcpEndpoint, TcpEndpointT;
import netkraft.net.tcp.tcb : TCPTV_2MSL_TICKS, TCPTV_KEEP_INIT_TICKS;
import netkraft.net.udp.endpoint : UdpEndpoint, UdpEndpointT, UDP_MAX_DATAGRAM, UDP_RX_QUEUE_LEN;
import netkraft.net.wire.checksum : internetChecksum, tcpChecksum;
import netkraft.net.wire.endian : writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPV4_HLEN_MIN, IPPROTO_TCP,
    Ipv4Header, TCP_ACK, TCP_FIN, TCP_HLEN_MIN, TCP_PSH, TCP_RST, TCP_SYN,
    TcpHeader, parseTcpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader;
import netkraft.net.wire.slice : MutPacketSlice;
import netkraft.posix.epoll;
import netkraft.posix.socket;
import netkraft.proto.types : RexmtMode;

@safe @nogc nothrow:

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

private struct ShimEnv
{
@safe @nogc nothrow:
    Ipv4Stack stack;
    UdpEndpoint udp;
    TcpEndpoint tcp;
    SocketTable tbl;
    static immutable ubyte[4] localIp = [10, 0, 2, 15];
    static immutable ubyte[4] peerIp = [10, 0, 2, 2];
    static immutable ubyte[6] localMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

    /// One stack, both endpoints, and the linked descriptor table.
    /// resolve false leaves ARP unresolved for wouldBlock tests.
    /// offload true enables the TX checksum seed and TSO4 (tickets
    /// f68a61f8b4, 81e97e63fb) for the emission-mark tests.
    bool setup(bool resolve = true, bool offload = false)
    {
        Ipv4Config cfg;
        cfg.localIp = localIp;
        cfg.netmask = [255, 255, 255, 0];
        cfg.gateway = peerIp;
        cfg.localMac = localMac;
        cfg.txChecksumOffload = offload;
        cfg.txSegmentOffload = offload;
        if (!stack.init(cfg))
            return false;
        if (resolve)
        {
            // Loopback identities share one MAC on this virtual link.
            stack.arp.update(localIp, localMac, 1);
            stack.arp.update(peerIp, localMac, 1);
        }
        return tbl.link(&stack, &udp, &tcp);
    }
}

/// Feed one frame back into the table and follow at most `depth`
/// emitted reply frames (handshake and close chains are short).
private void feed(ref SocketTable tbl, const(ubyte)[] frame, ulong nowMs, int depth)
{
    if (frame.length == 0 || depth == 0)
        return;
    ubyte[1514] reply;
    size_t n = tbl.ingest(frame, nowMs, reply[]);
    if (n > 0)
        feed(tbl, reply[0 .. n], nowMs + 1, depth - 1);
}

/// connect + loopback to ESTABLISHED on the client, with the child
/// queued on the listener backlog.
private void establish(ref ShimEnv e, int srv, int cli, ulong t0)
{
    ubyte[1514] txBuf;
    size_t txLen;
    immutable ushort port = e.tbl.localPortOf(srv);
    assert(port > 0);
    assert(e.tbl.connect(cli, e.localIp, port, t0, txBuf[], txLen) == SocketError.wouldBlock);
    assert(txLen > 0);
    feed(e.tbl, txBuf[0 .. txLen], t0, 4);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.ESTABLISHED);
    assert(e.tbl.backlogWaiting(srv) == 1);
}

/// Builds one Ethernet/IPv4/TCP test frame with correct checksums for
/// hand-crafted inputs (zero windows, probes).
private size_t makeTcpFrame(const ref ubyte[6] dstMac, const ref ubyte[6] srcMac,
        const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, ushort srcPort,
        ushort dstPort, uint seq, uint ack, ubyte flags, ushort window,
        const(ubyte)[] payload, ubyte[] frame)
{
    return makeTcpFrameOpts(dstMac, srcMac, srcIp, dstIp, srcPort, dstPort,
            seq, ack, flags, window, null, payload, frame);
}

/// Same builder with an explicit option area (already RFC-shaped,
/// four-byte aligned). The data offset covers header plus options.
private size_t makeTcpFrameOpts(const ref ubyte[6] dstMac, const ref ubyte[6] srcMac,
        const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, ushort srcPort,
        ushort dstPort, uint seq, uint ack, ubyte flags, ushort window,
        const(ubyte)[] opts, const(ubyte)[] payload, ubyte[] frame)
{
    immutable size_t tcpLen = TCP_HLEN_MIN + opts.length + payload.length;
    immutable size_t totalLen = IPV4_HLEN_MIN + tcpLen;
    immutable size_t frameLen = ETH_HLEN + totalLen;
    if (frame.length < frameLen)
        return 0;

    EthHeader eth;
    eth.dstMac = dstMac;
    eth.srcMac = srcMac;
    eth.etherType(ETH_P_IP);

    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.totalLength(cast(ushort) totalLen);
    ip.ttl = 64;
    ip.protocol = IPPROTO_TCP;
    ip.srcAddr = srcIp;
    ip.dstAddr = dstIp;

    TcpHeader th;
    th.srcPort(srcPort);
    th.dstPort(dstPort);
    th.seqNum(seq);
    th.ackNum(ack);
    th.setDataOffset(cast(ubyte)((TCP_HLEN_MIN + opts.length) / 4));
    th.flags = flags;
    th.window(window);
    th.checksum(0);
    th.urgentPtr(0);

    auto fs = MutPacketSlice(frame[0 .. frameLen]);
    if (!writeEthHeader(fs, eth))
        return 0;
    if (!writeIpv4Header(fs, ip))
        return 0;
    immutable size_t tcpStart = ETH_HLEN + IPV4_HLEN_MIN;
    auto ts = MutPacketSlice(frame[tcpStart .. tcpStart + tcpLen]);
    if (!writeTcpHeader(ts, th))
        return 0;
    if (!ts.writeBytes(opts))
        return 0;
    if (!ts.writeBytes(payload))
        return 0;

    ushort c = tcpChecksum(srcIp, dstIp, frame[tcpStart .. tcpStart + tcpLen]);
    writeU16BE(frame[tcpStart + 16 .. tcpStart + 18], c);
    ushort ipC = internetChecksum(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12], ipC);
    return frameLen;
}

// ---------------------------------------------------------------------------
// UDP
// ---------------------------------------------------------------------------

@("UDP: bind, sendTo/recvFrom round trip, readiness, connect, close")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[16] buf;
    ubyte[1514] txBuf;
    size_t wrote, txLen, n;

    int srv = e.tbl.socket(SocketType.dgram);
    int cli = e.tbl.socket(SocketType.dgram);
    assert(srv >= 0 && cli >= 0);
    assert(e.tbl.bind(srv, e.localIp, 7) == SocketError.ok);
    assert(e.tbl.localPortOf(srv) == 7);
    assert(e.tbl.ready(srv) == READY_WRITABLE); // empty: writable only
    assert(e.tbl.recv(srv, buf[], n) == SocketError.wouldBlock);

    // Request: client to the bound server (implicit ephemeral bind).
    assert(e.tbl.sendTo(cli, e.localIp, 7, cast(const(ubyte)[]) "PING", 10, txBuf[], wrote, txLen) == SocketError
            .ok);
    assert(wrote == 4 && txLen > 0);
    immutable ushort cliPort = e.tbl.localPortOf(cli);
    assert(cliPort >= 49152 && cliPort <= 65535);
    feed(e.tbl, txBuf[0 .. txLen], 11, 2);
    assert(e.tbl.ready(srv) == (READY_READABLE | READY_WRITABLE));

    ubyte[4] srcIp;
    ushort srcPort;
    assert(e.tbl.recvFrom(srv, buf[], n, srcIp, srcPort) == SocketError.ok);
    assert(n == 4 && buf[0 .. 4] == cast(const(ubyte)[]) "PING");
    assert(srcIp == e.localIp && srcPort == cliPort);
    assert(e.tbl.ready(srv) == READY_WRITABLE); // drained
    assert(e.tbl.recv(srv, buf[], n) == SocketError.wouldBlock);

    // Reply back to the client port.
    assert(e.tbl.sendTo(srv, srcIp, srcPort, cast(const(ubyte)[]) "PONG", 12,
            txBuf[], wrote, txLen) == SocketError.ok);
    feed(e.tbl, txBuf[0 .. txLen], 13, 2);
    assert(e.tbl.recv(cli, buf[], n) == SocketError.ok);
    assert(n == 4 && buf[0 .. 4] == cast(const(ubyte)[]) "PONG");

    // Connected dgram socket: send needs no address.
    int c2 = e.tbl.socket(SocketType.dgram);
    assert(e.tbl.send(c2, cast(const(ubyte)[]) "x", 14, txBuf[], wrote, txLen) == SocketError
            .invalid); // unconnected
    assert(e.tbl.connect(c2, e.localIp, 7, 14, txBuf[], txLen) == SocketError.ok);
    assert(e.tbl.send(c2, cast(const(ubyte)[]) "x", 14, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 1);

    assert(e.tbl.close(cli, 15, txBuf[], txLen) == SocketError.ok);
    assert(!e.tbl.isOpen(cli));
    assert(e.tbl.ready(cli) == 0);
}

@("UDP: wouldBlock on an unresolved route and on an empty queue; queue cap")
unittest
{
    // Unresolved ARP: the send stages the ARP request, holds the datagram
    // in UdpPendingTx, and returns ok. Once ARP resolves, flushOneUdpPending
    // replays the held datagram. [Ticket 8ed5a0d3cc]
    static ShimEnv e;
    assert(e.setup(false));
    ubyte[1514] txBuf;
    size_t wrote, txLen;
    int cli = e.tbl.socket(SocketType.dgram);
    assert(e.tbl.sendTo(cli, e.peerIp, 53, cast(const(ubyte)[]) "dns", 5, txBuf[], wrote, txLen) == SocketError
            .ok);
    assert(wrote == 3 && txLen > 0); // ARP request written, datagram held
    assert(e.tbl.udpPendingTxCount() == 1);
    assert(isWouldBlock(SocketError.wouldBlock));
    static immutable ubyte[6] pmac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    e.stack.arp.update(e.peerIp, pmac, 10);
    assert(e.tbl.flushOneUdpPending(10, txBuf[], txLen));
    assert(txLen > 0 && e.tbl.udpPendingTxCount() == 0);

    // Bound queue: UDP_RX_QUEUE_LEN datagrams wait, the rest drop.
    static ShimEnv q;
    assert(q.setup());
    ubyte[1514] qTx;
    int srv = q.tbl.socket(SocketType.dgram);
    assert(q.tbl.bind(srv, q.localIp, 7) == SocketError.ok);
    int c2 = q.tbl.socket(SocketType.dgram);
    foreach (i; 0 .. UDP_RX_QUEUE_LEN + 1)
    {
        ubyte[1] p = [cast(ubyte)('a' + i)];
        assert(q.tbl.sendTo(c2, q.localIp, 7, p[], 20, qTx[], wrote, txLen) == SocketError.ok);
        feed(q.tbl, qTx[0 .. txLen], 20 + i, 2);
    }
    ubyte[8] buf;
    size_t n;
    foreach (i; 0 .. UDP_RX_QUEUE_LEN)
    {
        assert(q.tbl.recv(srv, buf[], n) == SocketError.ok);
        assert(n == 1 && buf[0] == cast(ubyte)('a' + i));
    }
    assert(q.tbl.recv(srv, buf[], n) == SocketError.wouldBlock); // empty
}

// ---------------------------------------------------------------------------
// TCP
// ---------------------------------------------------------------------------

@("TCP: handshake, accept, data round trip, readiness transitions, close EOF")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[16] buf;
    ubyte[1514] txBuf;
    size_t wrote, txLen, n;

    int srv = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 4) == SocketError.ok);
    assert(e.tbl.ready(srv) == 0); // backlog empty: not readable
    int cli = e.tbl.socket(SocketType.stream);
    assert(e.tbl.ready(cli) == 0);
    establish(e, srv, cli, 100);

    // Connect completion surfaces as writable (POSIX EINPROGRESS rule).
    assert(pollOne(&e.tbl, cli) == POLL_OUT);
    assert(fcntlSetFl(&e.tbl, cli, 0) == 0);

    int acc;
    ubyte[4] peer;
    ushort peerPort;
    assert(e.tbl.accept(srv, acc, peer, peerPort) == SocketError.ok);
    assert(peer == e.localIp && peerPort == e.tbl.localPortOf(cli));
    TcpState st;
    assert(e.tbl.stateOf(acc, st) && st == TcpState.ESTABLISHED);
    int acc2;
    assert(e.tbl.accept(srv, acc2, peer, peerPort) == SocketError.wouldBlock);
    assert(acc2 == -1); // accept clears the out descriptor on wouldBlock
    assert(e.tbl.ready(acc) == READY_WRITABLE); // idle: writable only
    assert(e.tbl.recv(acc, buf[], n) == SocketError.wouldBlock);

    // Client to server.
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "hello", 101, txBuf[], wrote,
            txLen) == SocketError.ok);
    assert(wrote == 5 && txLen > 0);
    feed(e.tbl, txBuf[0 .. txLen], 102, 3);
    assert(e.tbl.ready(acc) == (READY_READABLE | READY_WRITABLE));
    assert(pollOne(&e.tbl, acc) == (POLL_IN | POLL_OUT));
    assert(e.tbl.recv(acc, buf[], n) == SocketError.ok);
    assert(n == 5 && buf[0 .. 5] == cast(const(ubyte)[]) "hello");
    assert(e.tbl.ready(acc) == READY_WRITABLE); // drained again
    assert(e.tbl.recv(acc, buf[], n) == SocketError.wouldBlock);

    // Server (accepted child) back to the client.
    assert(e.tbl.send(acc, cast(const(ubyte)[]) "world", 103, txBuf[], wrote,
            txLen) == SocketError.ok);
    feed(e.tbl, txBuf[0 .. txLen], 104, 3);
    assert(e.tbl.recv(cli, buf[], n) == SocketError.ok);
    assert(n == 5 && buf[0 .. 5] == cast(const(ubyte)[]) "world");

    // Close: FIN becomes EOF at the peer; the ghost absorbs the ACK.
    assert(e.tbl.close(cli, 105, txBuf[], txLen) == SocketError.ok);
    assert(txLen > 0);
    feed(e.tbl, txBuf[0 .. txLen], 106, 3);
    assert(!e.tbl.isOpen(cli));
    assert(e.tbl.atEof(acc));
    assert((e.tbl.ready(acc) & READY_READABLE) != 0);
    assert((pollOne(&e.tbl, acc) & POLL_HUP) != 0);
    assert(e.tbl.recv(acc, buf[], n) == SocketError.ok && n == 0); // EOF
    assert(e.tbl.stateOf(acc, st) && st == TcpState.CLOSE_WAIT);

    // Server half closes too: its FIN lands on the ghost, not a reset.
    assert(e.tbl.close(acc, 107, txBuf[], txLen) == SocketError.ok);
    feed(e.tbl, txBuf[0 .. txLen], 108, 3);
    assert(!e.tbl.isOpen(acc));
    TcpState srvSt;
    assert(e.tbl.stateOf(srv, srvSt) && srvSt == TcpState.LISTEN);

    // A new connection works after the first fully closed.
    int cli2 = e.tbl.socket(SocketType.stream);
    establish(e, srv, cli2, 200);
    assert(e.tbl.accept(srv, acc, peer, peerPort) == SocketError.ok);
    assert(peerPort == e.tbl.localPortOf(cli2));
}

@("TCP: connect refused by RST reports connRefused through every channel")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    size_t txLen, n;
    int cli = e.tbl.socket(SocketType.stream);
    assert(e.tbl.connect(cli, e.localIp, 9999, 50, txBuf[], txLen) == SocketError.wouldBlock);
    feed(e.tbl, txBuf[0 .. txLen], 51, 3); // no listener: RST answer
    assert(e.tbl.softError(cli) == SocketError.connRefused);
    assert(e.tbl.ready(cli) == (READY_READABLE | READY_ERROR));
    assert(pollOne(&e.tbl, cli) == (POLL_IN | POLL_ERR));
    assert(epollOf(&e.tbl, cli) == (EPOLL_IN | EPOLL_ERR));
    ubyte[4] probe;
    assert(e.tbl.recv(cli, probe[], n) == SocketError.connRefused);
    ubyte[4] sink;
    assert(e.tbl.connectPoll(cli, 52, txBuf[], txLen) == SocketError.connRefused);
    assert(e.tbl.connect(cli, e.localIp, 9998, 53, txBuf[], txLen) == SocketError.invalid); // descriptor spent on the error
}

@("TCP: dead-port answer carries the ack the SYN,ACK would have used")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] f, r;
    uint seq, ack;
    ubyte flags;

    // A bare SYN at the closed port draws RST,ACK. Its ACK field
    // acknowledges the SYN, so a kernel peer in SYN-SENT accepts the
    // answer and fails fast (RFC 793 Section 3.4, ticket a88e963834).
    // The old bare seq-0 answer failed that check and burned the SYN
    // retransmit schedule.
    size_t n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30000,
            8099, 50000, 0, TCP_SYN, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 60, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK));
    assert(seq == 0);
    assert(ack == 50001);

    // A bare FIN also occupies one sequence number.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30001, 8099,
            65534, 0, TCP_FIN, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 61, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK));
    assert(seq == 0);
    assert(ack == 65535);

    // Payload counts too: a SYN plus two octets ends at SEQ+3.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30002, 8099,
            1000, 0, TCP_SYN, 16384, cast(const(ubyte)[]) "xy", f[]);
    assert(e.tbl.ingest(f[0 .. n], 62, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK));
    assert(seq == 0);
    assert(ack == 1003);

    // An ACK-bearing input keeps its rule: echo into the seq field,
    // bare RST, no ACK.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30003, 8099,
            60000, 12345, TCP_ACK, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 63, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == TCP_RST);
    assert(seq == 12345);
    assert(ack == 0);

    // The listener arm applies the same rule.
    int srv = listenSrv(e);
    assert(srv >= 0);
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30004, 80, 1,
            7, TCP_ACK, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 64, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == TCP_RST);
    assert(seq == 7);
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30005, 80, 1,
            0, TCP_FIN, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 65, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK));
    assert(seq == 0);
    assert(ack == 2);
}

@("TCP: stray SYN,ACK at a live listener answers the RFC 9293 reset")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] f, r;
    uint seq, ack;
    ubyte flags;
    int srv = listenSrv(e);
    assert(srv >= 0);

    // A stray SYN,ACK (seq 1000, ack 2000) from a lost connection
    // matches no connection. RFC 9293 Section 3.10.7.2 answers any
    // ACK-bearing input in LISTEN <SEQ=SEG.ACK><CTL=RST>, so the seq
    // field carries the input ack and the answer is a bare RST
    // (ticket 7b37cd9e5b). The old build dropped it in silence and
    // the peer dialed a half-open socket until its own timers fired.
    size_t n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30010,
            80, 1000, 2000, TCP_SYN | TCP_ACK, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 70, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == TCP_RST);
    assert(seq == 2000);
    assert(ack == 0);

    // The listener stays live: a plain SYN still spawns a child and
    // draws a SYN,ACK.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30011, 80,
            500, 0, TCP_SYN, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 71, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_SYN | TCP_ACK));
}

@("TCP: listener flag mixes answer the same reset with and without cookie load")
unittest
{
    // Ticket 81d20a4f14 decision: a LISTEN socket answers one way with
    // or without cookie load. The cookie gate consumes only bare SYNs
    // and cookie completion ACKs. Every other mix falls to the shared
    // rstAnswerFields rule. RFC 9293 Section 3.10.7.2 step 2 demands
    // the ACK-bearing answer <SEQ=SEG.ACK><CTL=RST>. SYN+FIN reaches
    // no listener arm at all: the pre-lookup drop (ticket ae42848824)
    // answers it in silence in both modes.
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] f, r;
    uint seq, ack;
    ubyte flags;
    int srv = listenSrv(e);
    assert(srv >= 0);

    // Plain arm. A no-flag input occupies no sequence space, so the
    // answer is <SEQ=0><ACK=SEG.SEQ><CTL=RST,ACK>.
    size_t n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30020,
            80, 300, 0, 0, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 80, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK) && seq == 0 && ack == 300);

    // A FIN-only input occupies one octet: the answer acknowledges
    // SEG.SEQ+1.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30021, 80,
            301, 0, TCP_FIN, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 81, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK) && seq == 0 && ack == 302);

    // ACK+FIN bears the ACK flag: <SEQ=SEG.ACK><CTL=RST>, no ACK.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30022, 80,
            303, 7777, TCP_ACK | TCP_FIN, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 82, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == TCP_RST && seq == 7777 && ack == 0);

    // SYN+FIN dies before the socket lookup: silence.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30023, 80,
            304, 0, TCP_SYN | TCP_FIN, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 83, r[]) == 0);

    // Now the cookie arm on the same listener: policy attached,
    // cookies on, load level 3.
    static PolicyState pol;
    immutable ubyte[16] key = [
        0x9E, 0x37, 0x79, 0xB9, 0x7F, 0x4A, 0x7C, 0x15, 0x89, 0xE5, 0xBD, 0x78,
        0x0B, 0x1B, 0x0B, 0x1A
    ];
    pol = PolicyState.init;
    pol.installKey(1, key);
    pol.synCookieEnabled = true;
    pol.setLoadLevel(3);
    e.tbl.attachPolicy(&pol);

    // A bare SYN still rides the cookie path: one SYN,ACK, one send.
    // Ticket 305218a85d twin pin: the SYN offers MSS 1460 through the
    // option, and the cookie answer carries the v4 MSS option back,
    // proving the option area survives the cookie send path.
    static immutable ubyte[4] SYN_OPTS = [2, 4, 0x05, 0xB4];
    n = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp, 30024,
            80, 400, 0, TCP_SYN, 16384, SYN_OPTS[], null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 84, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_SYN | TCP_ACK) && pol.stats.synCookieSent == 1);
    assert(r[54] == 2 && r[55] == 4); // MSS option
    immutable ushort ansMss = cast(ushort)((r[56] << 8) | r[57]);
    assert(ansMss == 1460);

    // A bogus bare ACK carries no verifiable cookie. The defense keeps
    // it silent: the listener never answers unproven completion ACKs.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30025, 80,
            4001, 424242, TCP_ACK, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 85, r[]) == 0);
    assert(pol.stats.synCookieInvalid == 1);

    // The mixes the cookie gate does not consume answer exactly what
    // the plain arm answered above.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30026, 80,
            500, 0, 0, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 86, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK) && seq == 0 && ack == 500);

    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30027, 80,
            501, 0, TCP_FIN, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 87, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK) && seq == 0 && ack == 502);

    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30028, 80,
            503, 8888, TCP_ACK | TCP_FIN, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 88, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == TCP_RST && seq == 8888 && ack == 0);

    // SYN+FIN stays silent under cookie load too.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30029, 80,
            504, 0, TCP_SYN | TCP_FIN, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 89, r[]) == 0);

    // The cookie path still serves: a full cookie handshake spawns one
    // child onto the backlog.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30030, 80,
            600, 0, TCP_SYN, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 90, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_SYN | TCP_ACK));
    uint cookie = seq;
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30030, 80,
            601, cookie + 1, TCP_ACK, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 91, r[]) == 0);
    assert(pol.stats.synCookieValid == 1);
    assert(e.tbl.backlogWaiting(srv) == 1);
}

@("TCP: backlog queues children in order; the overflow SYN times out")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    size_t txLen;
    int srv = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 2) == SocketError.ok); // cap 2

    int[3] cli;
    ushort[3] cliPort;
    foreach (i; 0 .. 3)
    {
        cli[i] = e.tbl.socket(SocketType.stream);
        assert(e.tbl.connect(cli[i], e.localIp, 80, 300 + i * 5, txBuf[],
                txLen) == SocketError.wouldBlock);
        feed(e.tbl, txBuf[0 .. txLen], 301 + i * 5, 4);
        cliPort[i] = e.tbl.localPortOf(cli[i]);
    }
    // The third SYN found the backlog full (limit 2) and was dropped.
    assert(e.tbl.backlogWaiting(srv) == 2);
    TcpState st;
    assert(e.tbl.stateOf(cli[0], st) && st == TcpState.ESTABLISHED);
    assert(e.tbl.stateOf(cli[2], st) && st == TcpState.SYN_SENT);
    assert(e.tbl.ready(cli[2]) == 0); // connecting: no readiness yet

    int acc;
    ubyte[4] peer;
    ushort peerPort;
    assert(e.tbl.accept(srv, acc, peer, peerPort) == SocketError.ok);
    assert(peerPort == cliPort[0]); // FIFO order
    assert(e.tbl.accept(srv, acc, peer, peerPort) == SocketError.ok);
    assert(peerPort == cliPort[1]);
    assert(e.tbl.accept(srv, acc, peer, peerPort) == SocketError.wouldBlock);

    // The stale SYN expires: timeout error becomes visible.
    assert(e.tbl.connectTimeout(30_000, 5_000) == 1);
    assert(e.tbl.softError(cli[2]) == SocketError.timeout);
    assert((e.tbl.ready(cli[2]) & READY_ERROR) != 0);
    size_t n;
    ubyte[4] probe;
    assert(e.tbl.recv(cli[2], probe[], n) == SocketError.timeout);
}

@("TCP: a zero peer window buffers to the ring cap, then send wouldBlocks")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    size_t wrote, txLen, n;
    int srv = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 1) == SocketError.ok);
    int cli = e.tbl.socket(SocketType.stream);
    establish(e, srv, cli, 400);
    int acc;
    ubyte[4] peer;
    ushort peerPort;
    assert(e.tbl.accept(srv, acc, peer, peerPort) == SocketError.ok);

    // One byte on the wire so the client has unacknowledged space used.
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "x", 401, txBuf[], wrote, txLen) == SocketError.ok);

    // The hand-crafted zero-window ACK also acknowledges that byte:
    // it carries new progress, so the window freezes (ticket
    // deffa899f5: a duplicate ACK without progress could not shrink
    // the window).
    uint iss, sndUna, sndNxt, rcvNxt;
    assert(e.tbl.seqOf(cli, iss, sndUna, sndNxt, rcvNxt));
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            80, e.tbl.localPortOf(cli), rcvNxt, sndNxt, TCP_ACK, 0, null, frame[]);
    assert(flen > 0);
    feed(e.tbl, frame[0 .. flen], 403, 1);

    // Sends now only buffer: the ring holds POSIX_TX_RING_BYTES bytes
    // total, so the send that finds it full reports wouldBlock.
    ubyte[1024] big;
    // The "x" byte left the ring when it was flushed and acknowledged,
    // so the ring is empty again; it now holds POSIX_TX_RING_BYTES.
    size_t total = 0;
    while (total < POSIX_TX_RING_BYTES)
    {
        immutable size_t want = POSIX_TX_RING_BYTES - total < 1024 ? POSIX_TX_RING_BYTES - total
            : 1024;
        assert(e.tbl.send(cli, big[0 .. want], 404, txBuf[], wrote, txLen) == SocketError.ok);
        assert(wrote == want); // window 0: buffered, nothing flushed
        assert(txLen == 0);
        total += wrote;
    }
    assert(e.tbl.send(cli, big[0 .. 1], 405, txBuf[], wrote, txLen) == SocketError.wouldBlock);
    assert(wrote == 0);
    assert((e.tbl.ready(cli) & READY_WRITABLE) == 0); // ring full
}

@("TCP: poll and epoll shims track connect, data, error, and EOF")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    size_t wrote, txLen, n;
    int srv = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 2) == SocketError.ok);
    int cli = e.tbl.socket(SocketType.stream);

    int[2] fds;
    short[2] revents;
    fds[0] = cli;
    fds[1] = srv;
    establish(e, srv, cli, 500);
    // cli: writable (connected). srv: readable (one child queued).
    assert(pollArray(&e.tbl, fds[], revents[]) == 2);
    assert(revents[0] == POLL_OUT);
    assert(revents[1] == POLL_IN);

    int acc;
    ubyte[4] peer;
    ushort peerPort;
    assert(e.tbl.accept(srv, acc, peer, peerPort) == SocketError.ok);
    fds[0] = acc;
    assert(epollEvents(e.tbl.ready(acc), e.tbl.isOpen(acc), e.tbl.atEof(acc)) == EPOLL_OUT);

    assert(e.tbl.send(cli, cast(const(ubyte)[]) "d", 501, txBuf[], wrote, txLen) == SocketError.ok);
    feed(e.tbl, txBuf[0 .. txLen], 502, 3);
    assert(epollOf(&e.tbl, acc) == (EPOLL_IN | EPOLL_OUT));
    ubyte[4] one;
    assert(e.tbl.recv(acc, one[], n) == SocketError.ok && n == 1);

    // A bad descriptor maps to POLLNVAL and zero epoll bits.
    assert(pollOne(&e.tbl, 99) == POLL_NVAL);
    assert(epollEvents(e.tbl.ready(99), e.tbl.isOpen(99), false) == 0);
}

// ---------------------------------------------------------------------------
// Readiness contract: the query never consumes data
// ---------------------------------------------------------------------------

@("ready is side-effect free: repeated polls leave queue and bytes intact")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    size_t wrote, txLen, n;
    int srv = e.tbl.socket(SocketType.dgram);
    assert(e.tbl.bind(srv, e.localIp, 9) == SocketError.ok);
    int cli = e.tbl.socket(SocketType.dgram);
    assert(e.tbl.sendTo(cli, e.localIp, 9, cast(const(ubyte)[]) "keep", 5, txBuf[], wrote, txLen) == SocketError
            .ok);
    feed(e.tbl, txBuf[0 .. txLen], 6, 2);
    foreach (i; 0 .. 4)
        assert(e.tbl.ready(srv) == (READY_READABLE | READY_WRITABLE));
    ubyte[8] buf;
    assert(e.tbl.recv(srv, buf[], n) == SocketError.ok);
    assert(n == 4 && buf[0 .. 4] == cast(const(ubyte)[]) "keep");
}

// ---------------------------------------------------------------------------
// Timer clock (ticket 30c78c23e2)
// ---------------------------------------------------------------------------

/// Re-stamp both ARP entries at virtual time ms. The cache TTL is
/// 300 s (arp.d), so timer traces that run past it must refresh the
/// peer mapping to keep emitting TCP frames instead of ARP requests.
private void reseed(ref ShimEnv e, ulong ms)
{
    e.stack.arp.update(e.localIp, e.localMac, ms);
    e.stack.arp.update(e.peerIp, e.localMac, ms);
}

/// Read seq, ack, and flags from an emitted Ethernet/IPv4/TCP frame
/// (offsets: Ethernet 14 + IPv4 20 + TCP field positions).
private void tcpOf(const(ubyte)[] f, out uint seq, out uint ack, out ubyte flags)
{
    seq = (cast(uint) f[38] << 24) | (cast(uint) f[39] << 16) | (cast(uint) f[40] << 8) | f[41];
    ack = (cast(uint) f[42] << 24) | (cast(uint) f[43] << 16) | (cast(uint) f[44] << 8) | f[45];
    flags = f[47];
}

// Ticket 7b9efad76a: a controllable sink for the data-after-close retry test.
private __gshared bool afterCloseSinkBusy;
private __gshared size_t afterCloseSinkCalls;
private __gshared ubyte afterCloseSinkLastFlags;
private __gshared uint afterCloseSinkLastSeq;
private __gshared uint afterCloseSinkLastAck;

private int afterCloseSink(void* ctx, const(ubyte)* data, size_t len) @trusted @nogc nothrow
{
    cast(void) ctx;
    afterCloseSinkCalls += 1;
    if (len > 47)
    {
        afterCloseSinkLastFlags = data[47];
        afterCloseSinkLastSeq = (cast(uint) data[38] << 24) | (
                cast(uint) data[39] << 16) | (cast(uint) data[40] << 8) | data[41];
        afterCloseSinkLastAck = (cast(uint) data[42] << 24) | (
                cast(uint) data[43] << 16) | (cast(uint) data[44] << 8) | data[45];
    }
    return afterCloseSinkBusy ? 0 : 1;
}

private __gshared bool listenerSinkBusy;
private __gshared size_t listenerSinkCalls;
private __gshared size_t listenerSinkAccepted;
private __gshared ubyte[8] listenerSinkFlags;
private __gshared uint[8] listenerSinkSeq;
private __gshared uint[8] listenerSinkAck;

private int listenerSink(void* ctx, const(ubyte)* data, size_t len) @trusted @nogc nothrow
{
    cast(void) ctx;
    immutable size_t i = listenerSinkCalls++;
    if (i < listenerSinkFlags.length && len > 47)
    {
        listenerSinkFlags[i] = data[47];
        listenerSinkSeq[i] = (cast(uint) data[38] << 24) | (
                cast(uint) data[39] << 16) | (cast(uint) data[40] << 8) | data[41];
        listenerSinkAck[i] = (cast(uint) data[42] << 24) | (
                cast(uint) data[43] << 16) | (cast(uint) data[44] << 8) | data[45];
    }
    if (listenerSinkBusy)
        return 0;
    listenerSinkAccepted += 1;
    return 1;
}

/// Handshake to ESTABLISHED by manual frames (no listener): connect to
/// port 8099 and answer with a SYN,ACK that carries `window`.
private void handshakePeer(ref ShimEnv e, int cli, ulong t0, ushort window,
        ref uint iss, uint peerSeq = 40000)
{
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.connect(cli, e.localIp, 8099, t0, txBuf[], txLen) == SocketError.wouldBlock);
    uint sndUna, sndNxt, rcvNxt;
    assert(e.tbl.seqOf(cli, iss, sndUna, sndNxt, rcvNxt));
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, e.tbl.localPortOf(cli), peerSeq, iss + 1, TCP_SYN | TCP_ACK,
            window, null, frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], t0 + 10, txBuf[]) > 0);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.ESTABLISHED);
}

/// One pure ACK from the peer with sequence `peerSeq` and window `wnd`.
private void ingestAck(ref ShimEnv e, int cli, uint peerSeq, uint ack, ushort wnd, ulong ms)
{
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, e.tbl.localPortOf(cli), peerSeq, ack, TCP_ACK, wnd, null, frame[]);
    assert(flen > 0);
    ubyte[1514] reply;
    e.tbl.ingest(frame[0 .. flen], ms, reply[]);
}

@("TCP: connect arms both handshake timers; SYN,ACK cancels them")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.connect(cli, e.localIp, 8099, 1000, txBuf[], txLen) == SocketError.wouldBlock);

    // connect arms tt_rexmt in RexmtSyn mode at the RFC initial RTO:
    // 1000 + 1000 ms * SYN multiplier 1 = 2000 (tickets 74978079ca
    // and 8da92f8137: the unmeasured timer base is the 1 s clamp).
    // connect_1 also arms tt_conn_est with TCPTV_KEEP_INIT.
    ShimTimers t;
    assert(e.tbl.timersOf(cli, t));
    assert(t.rexmtArmed && t.rexmtMode == RexmtMode.RexmtSyn && t.rexmtShift == 0);
    assert(t.rexmtDeadline == 2000);
    assert(t.connEstArmed);
    assert(t.connEstDeadline == 1000 + TCPTV_KEEP_INIT_TICKS);
    assert(!t.persistArmed && !t.keepArmed);

    // The SYN,ACK acknowledges the SYN octet fully: both handshake
    // timers stop. deliver_in_2 clears tt_conn_est in the model.
    uint iss, sndUna, sndNxt, rcvNxt;
    assert(e.tbl.seqOf(cli, iss, sndUna, sndNxt, rcvNxt));
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, e.tbl.localPortOf(cli), 40000, iss + 1, TCP_SYN | TCP_ACK, 16384, null, frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 1010, txBuf[]) > 0);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.ESTABLISHED);
    assert(e.tbl.timersOf(cli, t));
    assert(!t.rexmtArmed && !t.connEstArmed);
    // The established descriptor starts the keep-alive idle clock at
    // the last peer segment: 1010 + 75000 ms.
    assert(t.keepArmed && t.keepDeadline == 1010 + POSIX_KEEP_IDLE_MS);
    assert(t.keepProbes == 0);

    // The old connection-establishment deadline cannot close the
    // established socket. The keep-alive deadline is still in the future.
    assert(e.tbl.tickTimers(1000 + TCPTV_KEEP_INIT_TICKS, txBuf[], txLen) == 0);
    assert(e.tbl.stateOf(cli, st) && st == TcpState.ESTABLISHED);
}

@("TCP: connection-establishment expiry closes SYN_SENT without output")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    ubyte[1514] txBuf;
    size_t txLen;
    immutable ulong connEstDeadline = 1000 + TCPTV_KEEP_INIT_TICKS;
    assert(e.tbl.connect(cli, e.localIp, 8099, 1000, txBuf[], txLen) == SocketError.wouldBlock);

    // Drain the earlier SYN RTO firings. The next RTO is at 128000,
    // but the 75 s connection-establishment deadline comes first.
    enum ulong[6] fires = [2000, 4000, 8000, 16000, 32000, 64000];
    foreach (ms; fires)
        assert(e.tbl.tickTimers(ms, txBuf[], txLen) == 1 && txLen == 58);

    // A fire-free scan rebuilds the cached lower bound. It must include
    // the 76000 connection deadline, not only the next RTO at 128000.
    assert(e.tbl.tickTimers(64000, txBuf[], txLen) == 0 && txLen == 0);

    ShimTimers t;
    assert(e.tbl.timersOf(cli, t) && t.connEstArmed);
    assert(t.connEstDeadline == connEstDeadline);
    assert(e.tbl.tickTimers(connEstDeadline, txBuf[], txLen) == 1 && txLen == 0);

    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSED);
    assert(e.tbl.softError(cli) == SocketError.timeout);
    assert(e.tbl.ready(cli) == (READY_READABLE | READY_ERROR));
    assert(e.tbl.activeTimersCount() == 0);
    assert(e.tbl.timersOf(cli, t));
    assert(!t.rexmtArmed && !t.connEstArmed && !t.persistArmed && !t.keepArmed);
    assert(!t.delackArmed && !t.finWait2Armed);

    ubyte[8] buf;
    size_t n;
    assert(e.tbl.recv(cli, buf[], n) == SocketError.timeout);
    assert(e.tbl.connectPoll(cli, connEstDeadline, txBuf[], txLen) == SocketError.timeout);
    assert(txLen == 0);
    assert(e.tbl.tickTimers(connEstDeadline, txBuf[], txLen) == 0 && txLen == 0);
}

@("TCP: simultaneous open answers a crossing SYN with SYN,ACK and converges")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.connect(cli, e.localIp, 8099, 1000, txBuf[], txLen) == SocketError.wouldBlock);
    uint iss, sndUna, sndNxt, rcvNxt;
    assert(e.tbl.seqOf(cli, iss, sndUna, sndNxt, rcvNxt));

    // A bare peer SYN (31000) crosses our SYN: RFC 793 SYN-SENT step 4
    // repeats our SYN octet as a SYN,ACK and moves to SYN-RECEIVED.
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, e.tbl.localPortOf(cli), 31000, 0, TCP_SYN, 16384, null, frame[]);
    assert(flen > 0);
    size_t rn = e.tbl.ingest(frame[0 .. flen], 1005, txBuf[]);
    assert(rn > 0);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == (TCP_SYN | TCP_ACK));
    // RFC 793 section 3.4: a SYN,ACK advertises the pinned MSS, also
    // when it answers a crossing SYN (ticket e8728d0db0).
    assert(tcpOptionsOf(txBuf[0 .. rn]) == pinnedMssOption[]);
    assert(rn == ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN + 4);
    assert(seq == iss); // the same SYN octet, re-acknowledged
    assert(ack == 31001); // the peer SYN is consumed
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.SYN_RECEIVED);

    // The SYN,ACK stays outstanding: the RTO keeps running. The
    // crossing SYN clears tt_conn_est in deliver_in_2.
    ShimTimers t;
    assert(e.tbl.timersOf(cli, t) && t.rexmtArmed && t.rexmtMode == RexmtMode.RexmtSyn);
    assert(!t.connEstArmed);

    // The peer final ACK completes the handshake on the accept path.
    flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp, 8099,
            e.tbl.localPortOf(cli), 31001, iss + 1, TCP_ACK, 16384, null, frame[]);
    assert(flen > 0);
    e.tbl.ingest(frame[0 .. flen], 1010, txBuf[]);
    assert(e.tbl.stateOf(cli, st) && st == TcpState.ESTABLISHED);
    assert(e.tbl.timersOf(cli, t) && !t.rexmtArmed && !t.connEstArmed);

    // Data after the crossing SYN is in-window: the reassembly buffer
    // was rebased onto the peer ISN by the crossing SYN itself, so the
    // segment is acknowledged whole (packetdrill ticket 1b2416a05d).
    // RFC 1122 delayed ACK now holds the first segment's ACK
    // (ticket 85f7fd8cdb): ingest stays silent and the deadline emits it.
    ubyte[3] payload = ['a', 'b', 'c'];
    flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp, 8099,
            e.tbl.localPortOf(cli), 31001, iss + 1, TCP_ACK | TCP_PSH, 16384, payload[], frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 1015, txBuf[]) == 0);
    ShimTimers dt;
    assert(e.tbl.timersOf(cli, dt) && dt.pendingAck && dt.delackDeadline == 1215);
    assert(e.tbl.tickTimers(1215, txBuf[], txLen) == 1 && txLen == 54);
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == TCP_ACK);
    assert(ack == 31004);
}

@("TCP: each RTO fire retransmits and arms the next pinned BSD shift")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.connect(cli, e.localIp, 8099, 1000, txBuf[], txLen) == SocketError.wouldBlock);

    // Nothing fires one ms early.
    assert(e.tbl.tickTimers(1999, txBuf[], txLen) == 0 && txLen == 0);

    // shift 0 -> 1: deadline 2000 + 1000 * 2 = 4000 (the unmeasured
    // base is the RFC 6298 1 s clamp, ticket 8da92f8137; SYN losses
    // double on it from the first repeat, ticket b74518d85d).
    assert(e.tbl.tickTimers(2000, txBuf[], txLen) == 1);
    assert(txLen == 58); // the repeated SYN carries the MSS option
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert((flags & TCP_SYN) != 0 && ack == 0);
    ShimTimers t;
    assert(e.tbl.timersOf(cli, t));
    assert(t.rexmtArmed && t.rexmtShift == 1 && t.rexmtDeadline == 4000);

    // shift 1 -> 2: deadline 4000 + 1000 * 4 = 8000.
    assert(e.tbl.tickTimers(4000, txBuf[], txLen) == 1);
    assert(e.tbl.timersOf(cli, t) && t.rexmtShift == 2 && t.rexmtDeadline == 8000);

    // shift 2 -> 3: deadline 8000 + 1000 * 8 = 16000.
    assert(e.tbl.tickTimers(8000, txBuf[], txLen) == 1);
    assert(e.tbl.timersOf(cli, t) && t.rexmtShift == 3 && t.rexmtDeadline == 16000);
}

@("TCP: a partial ack restarts the RTO at the current shift; a full ack stops it")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);

    ubyte[1514] txBuf;
    size_t wrote, txLen;
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "hello", 2000, txBuf[], wrote,
            txLen) == SocketError.ok);
    assert(wrote == 5 && txLen == 59); // 54-byte header + 5 payload bytes
    ShimTimers t;
    assert(e.tbl.timersOf(cli, t));
    assert(t.rexmtMode == RexmtMode.Rexmt && t.rexmtShift == 0);
    assert(t.rexmtDeadline == 2000 + 1000); // RFC initial RTO base (8da92f8137)

    // The ACK never arrives: the RTO retransmits the whole segment
    // and arms shift 1.
    assert(e.tbl.tickTimers(2999, txBuf[], txLen) == 0);
    assert(e.tbl.tickTimers(3000, txBuf[], txLen) == 1);
    assert(txLen == 59);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1 && ack == 40001);
    assert(e.tbl.timersOf(cli, t) && t.rexmtShift == 1);
    assert(t.rexmtDeadline == 3000 + 2000);

    // A partial ack (3 of 5 octets) restarts the timer at shift 1.
    ingestAck(e, cli, 40001, iss + 4, 16384, 9000);
    assert(e.tbl.timersOf(cli, t) && t.rexmtArmed && t.rexmtShift == 1);
    assert(t.rexmtDeadline == 9000 + 2000);

    // The full ack stops the timer.
    ingestAck(e, cli, 40001, iss + 6, 16384, 9500);
    assert(e.tbl.timersOf(cli, t) && !t.rexmtArmed);
}

@("TCP: persist probes a closed window, doubles, and a reopen flushes the bytes")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    // The SYN,ACK itself advertises window 0: the persist clock then
    // probes for a reopen (ticket deffa899f5: only the first window
    // image can carry a shrink, so the peer starts with the closed
    // window).
    handshakePeer(e, cli, 500, 0, iss);

    // The bytes buffer in the ring; nothing goes on the wire and the
    // persist timer arms at 700 + 6000.
    ubyte[1514] txBuf;
    size_t wrote, txLen;
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "stuck", 700, txBuf[], wrote,
            txLen) == SocketError.ok);
    assert(wrote == 5 && txLen == 0);
    ShimTimers t;
    assert(e.tbl.timersOf(cli, t));
    assert(t.persistArmed && t.persistDeadline == 6700);

    // Bare ACK probes at 6700, 18700, and 42700: the interval
    // doubles (6000, 12000, 24000 ms).
    assert(e.tbl.tickTimers(6699, txBuf[], txLen) == 0);
    assert(e.tbl.tickTimers(6700, txBuf[], txLen) == 1);
    assert(txLen == 54);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == TCP_ACK && seq == iss + 1 && ack == 40001);
    assert(e.tbl.timersOf(cli, t) && t.persistDeadline == 18700);
    assert(e.tbl.tickTimers(18700, txBuf[], txLen) == 1);
    assert(e.tbl.timersOf(cli, t) && t.persistDeadline == 42700);
    assert(e.tbl.tickTimers(42700, txBuf[], txLen) == 1);
    assert(e.tbl.timersOf(cli, t) && t.persistDeadline == 90700);

    // The peer reopens the window: the timer stops and the queued
    // bytes flush with this segment.
    ingestAck(e, cli, 40001, iss + 1, 8192, 95000);
    assert(e.tbl.timersOf(cli, t));
    assert(!t.persistArmed);
    assert(t.rexmtArmed && t.rexmtShift == 0 && t.rexmtDeadline == 96000);

    // The data send armed the RTO; one fire repeats the segment.
    assert(e.tbl.tickTimers(96000, txBuf[], txLen) == 1);
    assert(txLen == 59);
    assert(txBuf[54 .. 59] == cast(const(ubyte)[]) "stuck");
}

@("close with unsent ring bytes defers; the pump drains and the tail carries FIN")
unittest
{
    // Ticket 2b0ac86a6b.
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 500, 16384, iss);
    immutable ushort cliPort = e.tbl.localPortOf(cli); // the fd dies at close
    ingestAck(e, cli, 40001, iss + 1, 16384, 550); // our SYN acknowledged

    // One send moves the first segment; the rest stays queued.
    ubyte[2048] body;
    body[] = 'a';
    ubyte[1514] txBuf;
    size_t wrote, txLen;
    assert(e.tbl.send(cli, body[], 600, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 2048 && txLen == 1514);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1 && flags == TCP_ACK); // PSH stays off: tail follows

    // close(2) finds 588 queued bytes: no FIN now, and the fd dies.
    assert(e.tbl.close(cli, 700, txBuf[], txLen) == SocketError.ok);
    assert(txLen == 0);
    TcpState st;
    assert(!e.tbl.stateOf(cli, st));

    // The pump timer fires at 800: the 588-byte tail leaves with the
    // FIN riding on it, and the pump stops with the FIN.
    assert(e.tbl.tickTimers(799, txBuf[], txLen) == 0);
    assert(e.tbl.tickTimers(800, txBuf[], txLen) == 1);
    assert(txLen == 54 + 588);
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1461 && flags == cast(ubyte)(TCP_FIN | TCP_PSH | TCP_ACK));
    assert(txBuf[54 .. 642] == body[1460 .. 2048]);
    assert(e.tbl.tickTimers(900, txBuf[], txLen) == 0);

    // The peer acknowledges the last byte plus the FIN: FIN_WAIT_2
    // owes no frame.
    // ARP entry refresh: the model answers an arriving ACK in
    // FIN_WAIT_2 with a bare ACK, which needs the next hop resolved.
    reseed(e, 1150);
    immutable size_t finAckOut = ingestAckTo(e, cliPort, 40001, iss + 2050, 16384, 1200, txBuf[]);
    assert(finAckOut == 0 || finAckOut == 54, "len");
    if (finAckOut == 54)
        assert(txBuf[47] == TCP_ACK);
}

@("close on a drained ring keeps the immediate FIN")
unittest
{
    // Ticket 2b0ac86a6b regression guard: the fast path stays.
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 500, 16384, iss);
    ingestAck(e, cli, 40001, iss + 1, 16384, 550);
    ubyte[1514] txBuf;
    size_t wrote, txLen;
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "small", 600, txBuf[], wrote,
            txLen) == SocketError.ok);
    assert(txLen == 59);
    ingestAck(e, cli, 40001, iss + 6, 16384, 700); // everything acknowledged

    assert(e.tbl.close(cli, 800, txBuf[], txLen) == SocketError.ok);
    assert(txLen == 54);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 6 && flags == cast(ubyte)(TCP_FIN | TCP_ACK));
}

@("peer ACKs alone drive the deferred drain to the FIN")
unittest
{
    // Ticket 2b0ac86a6b: no tickTimers call runs here. The reopen ACK
    // flushes through the ingest path, and later in-window ACKs keep
    // the release moving until the FIN rides the tail.
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    // The SYN,ACK itself advertises window 0 (ticket deffa899f5: a
    // duplicate ACK with no new progress cannot close the window, so
    // the peer starts with it closed).
    handshakePeer(e, cli, 500, 0, iss);
    immutable ushort cliPort = e.tbl.localPortOf(cli); // the fd dies at close
    ubyte[2048] body;
    body[] = 'b';
    ubyte[1514] txBuf;
    size_t wrote, txLen;
    assert(e.tbl.send(cli, body[], 600, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 2048 && txLen == 0);
    assert(e.tbl.close(cli, 700, txBuf[], txLen) == SocketError.ok);
    assert(txLen == 0);

    // Reopen: the ACK frame itself carries the first release.
    assert(ingestAckTo(e, cliPort, 40001, iss + 1, 8192, 800, txBuf[]) == 1514);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1 && flags == TCP_ACK && txBuf[54] == 'b');
    assert(ingestAckTo(e, cliPort, 40001, iss + 1, 8192, 900, txBuf[]) == 54 + 588);
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1461 && flags == cast(ubyte)(TCP_FIN | TCP_PSH | TCP_ACK));

    // The drain finished: the pump timer is gone with the FIN.
    assert(e.tbl.tickTimers(1200, txBuf[], txLen) == 0);
}

@("CLOSE_WAIT close defers; the drain ends at LAST_ACK with the FIN")
unittest
{
    // Ticket 2b0ac86a6b: half-close first, then a close with queued
    // bytes. The tail FIN enters LAST_ACK.
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    // The SYN,ACK itself advertises window 0 (ticket deffa899f5: the
    // duplicate ACK form of a window close no longer sticks).
    handshakePeer(e, cli, 500, 0, iss);
    immutable ushort cliPort = e.tbl.localPortOf(cli); // the fd dies at close

    ubyte[1514] txBuf;

    // The bytes queue behind the closed window while ESTABLISHED.
    ubyte[300] body;
    body[] = 'c';
    size_t wrote, txLen;
    assert(e.tbl.send(cli, body[], 600, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 300 && txLen == 0);

    // Peer FIN over the outstanding bytes opens CLOSE_WAIT with the
    // ring still holding data.
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, cliPort, 40001, iss + 1, TCP_FIN | TCP_ACK, 0, null, frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 650, txBuf[]) > 0);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSE_WAIT);

    // close(2) defers: the FIN must ride the queued run.
    assert(e.tbl.close(cli, 700, txBuf[], txLen) == SocketError.ok);
    assert(txLen == 0);

    // The pump probes the closed window once, then the reopen flushes
    // the whole run with the FIN.
    size_t n;
    assert(e.tbl.tickTimers(850, txBuf[], n) == 1);
    assert(n == 54);
    assert(ingestAckTo(e, cliPort, 40002, iss + 1, 8192, 900, txBuf[]) == 54 + 300);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1 && flags == cast(ubyte)(TCP_FIN | TCP_PSH | TCP_ACK));
    assert(txBuf[54 .. 354] == body[]);
}

@("deferred tail never rides a GSO frame with TSO4 negotiated")
unittest
{
    // Ticket 2b0ac86a6b on a TSO4 device (ticket 81e97e63fb config).
    static ShimEnv e;
    assert(e.setup(true, true));
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 500, 0, iss); // window opens after the drain is armed
    immutable ushort cliPort = e.tbl.localPortOf(cli); // the fd dies at close
    ubyte[2048] body;
    body[] = 'd';
    ubyte[3072] txBuf;
    size_t wrote, txLen;
    assert(e.tbl.send(cli, body[], 600, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 2048 && txLen == 0);
    assert(e.tbl.close(cli, 600, txBuf[], txLen) == SocketError.ok);
    assert(txLen == 0);

    // Closed-window pump: one ACK probe at the fixed 100 ms interval.
    assert(e.tbl.tickTimers(700, txBuf[], txLen) == 1);
    assert(txLen == 54);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == TCP_ACK && seq == iss + 1);

    // Reopen: the first release is capped at one MSS by the closing
    // rule and stays unmerged.
    assert(ingestAckTo(e, cliPort, 40001, iss + 1, 2920, 750, txBuf[]) == 1514);
    auto mark = e.tbl.takeTxOffload();
    assert(!mark.gsoTcp4 && mark.gsoSize == 0);
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1 && flags == TCP_ACK);

    // The tail: plain, FIN-bearing.
    assert(e.tbl.tickTimers(850, txBuf[], txLen) == 1);
    assert(txLen == 54 + 588);
    mark = e.tbl.takeTxOffload();
    assert(!mark.gsoTcp4);
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1461 && flags == cast(ubyte)(TCP_FIN | TCP_PSH | TCP_ACK));
}

/// One pure ACK from the peer, like ingestAck, but hands the table's
/// emitted frame back in `reply` (the deferred-close drains emit there).
private size_t ingestAckFrame(ref ShimEnv e, int cli, uint peerSeq, uint ack,
        ushort wnd, ulong ms, ubyte[] reply)
{
    return ingestAckTo(e, e.tbl.localPortOf(cli), peerSeq, ack, wnd, ms, reply);
}

/// Same, addressed to a saved port: close(2) kills the fd, and the
/// deferred-close tests must keep addressing the slot after that.
private size_t ingestAckTo(ref ShimEnv e, ushort dport, uint peerSeq, uint ack,
        ushort wnd, ulong ms, ubyte[] reply)
{
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, dport, peerSeq, ack, TCP_ACK, wnd, null, frame[]);
    assert(flen > 0);
    return e.tbl.ingest(frame[0 .. flen], ms, reply[]);
}

/// Drain earlier timer firings without hiding a later FIN_WAIT_2 expiry.
private void drainDueTimers(ref SocketTable tbl, ulong nowMs, ubyte[] txBuf, out size_t txLen)
{
    for (int n = 0; n < 32; ++n)
        if (tbl.tickTimers(nowMs, txBuf, txLen) == 0)
            return;
    assert(false, "timer drain did not quiesce");
}

@("TCP: keep-alive probes, an answer resets the count, expiry latches a timeout")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ubyte[1514] txBuf;
    size_t txLen;

    ShimTimers t;
    assert(e.tbl.timersOf(cli, t) && t.keepDeadline == 76010);

    // Probes 1 and 2 at the 75000 ms deadlines.
    assert(e.tbl.tickTimers(76010, txBuf[], txLen) == 1);
    assert(txLen == 54);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == TCP_ACK && seq == iss + 1 && ack == 40001);
    assert(e.tbl.tickTimers(151010, txBuf[], txLen) == 1);
    assert(e.tbl.timersOf(cli, t) && t.keepProbes == 2);

    // The peer answers: the probe count resets and the idle clock
    // restarts at 151010 + 75000; the same-ms tick no longer fires.
    ingestAck(e, cli, 40001, iss + 1, 16384, 151010);
    assert(e.tbl.timersOf(cli, t) && t.keepProbes == 0);
    assert(t.keepDeadline == 226010);
    assert(e.tbl.tickTimers(151010, txBuf[], txLen) == 0);

    // Silence: probes 1..8 at every deadline, past the ARP TTL
    // refreshes.
    reseed(e, 250000);
    enum ulong[6] due1 = [226010, 301010, 376010, 451010, 526010, 601010];
    foreach (ms; due1)
    {
        if (ms == 601010)
            reseed(e, 560000);
        assert(e.tbl.tickTimers(ms, txBuf[], txLen) == 1 && txLen == 54);
    }
    enum ulong[2] due2 = [676010, 751010];
    foreach (ms; due2)
        assert(e.tbl.tickTimers(ms, txBuf[], txLen) == 1 && txLen == 54);
    assert(e.tbl.timersOf(cli, t) && t.keepProbes == 8);

    // The ninth expiry is past the cap: the connection dies with a
    // latched timeout and no frame.
    assert(e.tbl.tickTimers(826010, txBuf[], txLen) == 1);
    assert(txLen == 0);
    assert(e.tbl.softError(cli) == SocketError.timeout);
    assert(e.tbl.ready(cli) == (READY_READABLE | READY_ERROR));
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSED);
    ubyte[8] buf;
    size_t n;
    assert(e.tbl.recv(cli, buf[], n) == SocketError.timeout);
    assert(e.tbl.timersOf(cli, t) && !t.rexmtArmed && !t.persistArmed && !t.keepArmed);
    assert(e.tbl.isOpen(cli)); // the descriptor stays open until close
    assert(e.tbl.close(cli, 826200, txBuf[], txLen) == SocketError.ok);
    assert(!e.tbl.isOpen(cli));
}

@("TCP: FIN_WAIT_2 ACK-only closes expire and release slots")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    size_t txLen;
    foreach (i; 0 .. 8)
    {
        int cli = e.tbl.socket(SocketType.stream);
        assert(cli >= 0);
        uint iss;
        handshakePeer(e, cli, 1000 + i * 1000, 16384, iss);
        ushort port = e.tbl.localPortOf(cli);
        assert(e.tbl.close(cli, 2000 + i * 1000, txBuf[], txLen) == SocketError.ok);
        ingestAckTo(e, port, 40001, iss + 2, 16384, 2010 + i * 1000, txBuf[]);
        assert(e.tbl.activeRingsCount() == 1);
        assert(e.tbl.activeTimersCount() == 1);
        reseed(e, 560000 + i * 1000);
        drainDueTimers(e.tbl, 602009 + i * 1000, txBuf[], txLen);
        assert(e.tbl.tickTimers(602010 + i * 1000, txBuf[], txLen) == 1);
        assert(txLen == 0);
        assert(e.tbl.activeRingsCount() == 0);
        assert(e.tbl.activeTimersCount() == 0);
    }
    int next = e.tbl.socket(SocketType.stream);
    assert(next >= 0);
}

@("TCP: FIN_WAIT_2 timer refreshes on received segments")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.close(cli, 2000, txBuf[], txLen) == SocketError.ok);
    ingestAckTo(e, port, 40001, iss + 2, 16384, 2010, txBuf[]);
    reseed(e, 290000);
    ingestAckTo(e, port, 40001, iss + 2, 16384, 300000, txBuf[]);
    reseed(e, 850000);
    drainDueTimers(e.tbl, 602010, txBuf[], txLen);
    drainDueTimers(e.tbl, 899999, txBuf[], txLen);
    assert(e.tbl.tickTimers(900000, txBuf[], txLen) == 1);
    assert(txLen == 0);
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
}

@("TCP: data after close emits RST and releases the slot")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.close(cli, 2000, txBuf[], txLen) == SocketError.ok);
    ingestAckTo(e, port, 40001, iss + 2, 16384, 2010, txBuf[]);
    assert(e.tbl.activeRingsCount() == 1);

    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, iss + 2, TCP_ACK | TCP_PSH, 16384,
            cast(const(ubyte)[]) "x", frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 2020, txBuf[]) == 54);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    // An ACK input produces RST without ACK at the incoming ACK number.
    assert(flags == TCP_RST);
    assert(seq == iss + 2);
    assert(ack == 0);
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
    assert(e.tbl.timeWaitCount() == 0);
}

@("TCP: non-ACK data after close builds RST|ACK from the input segment")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.close(cli, 2000, txBuf[], txLen) == SocketError.ok);
    ingestAckTo(e, port, 40001, iss + 2, 16384, 2010, txBuf[]);

    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, 0, TCP_PSH, 16384, cast(const(ubyte)[]) "x", frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 2020, txBuf[]) == 54);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK));
    assert(seq == 0);
    assert(ack == 40002);
    assert(e.tbl.activeRingsCount() == 0);
}

@("TCP: non-ACK RST ACK uses modular sequence arithmetic")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss, 0xFFFF_FFFEu);
    ushort port = e.tbl.localPortOf(cli);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.close(cli, 2000, txBuf[], txLen) == SocketError.ok);

    // rcv_nxt is 0xffffffff after the peer SYN. Two payload octets at
    // 0xffffffff end at one, which is new in modular sequence space.
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 0xFFFF_FFFFu, 0, TCP_PSH, 16384, cast(const(ubyte)[]) "xx", frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 2020, txBuf[]) == 54);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK));
    assert(seq == 0);
    assert(ack == 1);
    assert(e.tbl.activeRingsCount() == 0);
}

@("TCP: duplicate and old data after close keep the slot")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.close(cli, 2000, txBuf[], txLen) == SocketError.ok);
    ingestAckTo(e, port, 40001, iss + 2, 16384, 2010, txBuf[]);

    ubyte[1514] frame;
    ubyte[1514] reply;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40000, iss + 2, TCP_ACK | TCP_PSH, 16384,
            cast(const(ubyte)[]) "x", frame[]);
    assert(flen > 0);
    size_t n = e.tbl.ingest(frame[0 .. flen], 2020, reply[]);
    if (n > 0)
    {
        uint seq, ack;
        ubyte flags;
        tcpOf(reply[], seq, ack, flags);
        assert((flags & TCP_RST) == 0);
    }
    assert(e.tbl.activeRingsCount() == 1);

    // Two octets at 0xffffffff end at one. The modular end is old,
    // not a new payload, and must not release the closed slot.
    flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp, 8099,
            port, 0xFFFF_FFFFu, iss + 2, TCP_ACK | TCP_PSH, 16384,
            cast(const(ubyte)[]) "xx", frame[]);
    assert(flen > 0);
    n = e.tbl.ingest(frame[0 .. flen], 2021, reply[]);
    if (n > 0)
    {
        uint seq, ack;
        ubyte flags;
        tcpOf(reply[], seq, ack, flags);
        assert((flags & TCP_RST) == 0);
    }
    assert(e.tbl.activeRingsCount() == 1);
}

@("TCP: RST input after close is not answered with another RST")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.close(cli, 2000, txBuf[], txLen) == SocketError.ok);
    ingestAckTo(e, port, 40001, iss + 2, 16384, 2010, txBuf[]);

    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, iss + 2, TCP_RST | TCP_ACK | TCP_PSH, 16384,
            cast(const(ubyte)[]) "x", frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 2020, txBuf[]) == 0);
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
}

@("TCP: SYN input after close does not trigger the data-after-close reset")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.close(cli, 2000, txBuf[], txLen) == SocketError.ok);
    ingestAckTo(e, port, 40001, iss + 2, 16384, 2010, txBuf[]);

    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, 0, TCP_SYN | TCP_PSH, 16384, cast(const(ubyte)[]) "x", frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 2020, txBuf[]) == 0);
    assert(e.tbl.activeRingsCount() == 1);
}

@("TCP: a busy sink keeps the closed slot and retries the RST")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.close(cli, 2000, txBuf[], txLen) == SocketError.ok);
    ingestAckTo(e, port, 40001, iss + 2, 16384, 2010, txBuf[]);
    assert(e.tbl.activeRingsCount() == 1);

    afterCloseSinkCalls = 0;
    afterCloseSinkBusy = true;
    e.tbl.setEmitSink(&afterCloseSink);
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, iss + 2, TCP_ACK | TCP_PSH, 16384,
            cast(const(ubyte)[]) "x", frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 2020, txBuf[]) == 0);
    assert(afterCloseSinkCalls == 1);
    assert(e.tbl.activeRingsCount() == 1);

    // The first retry is still refused. The slot and its one millisecond
    // retry remain alive until the sink accepts the reset.
    assert(e.tbl.tickTimers(2021, txBuf[], txLen) == 1);
    assert(txLen == 0);
    assert(afterCloseSinkCalls == 2);
    assert(e.tbl.activeRingsCount() == 1);
    afterCloseSinkBusy = false;
    assert(e.tbl.tickTimers(2022, txBuf[], txLen) == 1);
    assert(txLen == 0);
    assert(afterCloseSinkCalls == 3);
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
    e.tbl.setEmitSink(null);
}

@("TCP: pending RST wins over an exhausted RTO while the sink is busy")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.close(cli, 2000, txBuf[], txLen) == SocketError.ok);
    assert(e.tbl.activeRingsCount() == 1);

    afterCloseSinkCalls = 0;
    afterCloseSinkLastFlags = 0;
    afterCloseSinkBusy = false;
    e.tbl.setEmitSink(&afterCloseSink);

    // Keep FIN unacknowledged and advance through shifts 0..11. The next
    // RTO expiry would drop the slot if it ran before the pending RST.
    ulong now = 2000;
    foreach (i; 0 .. 12)
    {
        now += 64_000;
        reseed(e, now);
        assert(e.tbl.tickTimers(now, txBuf[], txLen) == 1);
        assert(e.tbl.activeRingsCount() == 1);
    }
    assert(afterCloseSinkCalls == 12);

    afterCloseSinkBusy = true;
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, iss + 2, TCP_ACK | TCP_PSH, 16384,
            cast(const(ubyte)[]) "x", frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], now, txBuf[]) == 0);
    assert(afterCloseSinkCalls == 13);
    assert(afterCloseSinkLastFlags == TCP_RST);
    assert(e.tbl.activeRingsCount() == 1);

    now += 1;
    reseed(e, now);
    assert(e.tbl.tickTimers(now, txBuf[], txLen) == 1);
    assert(afterCloseSinkCalls == 14);
    assert(afterCloseSinkLastFlags == TCP_RST);
    assert(e.tbl.activeRingsCount() == 1);

    afterCloseSinkBusy = false;
    now += 1;
    assert(e.tbl.tickTimers(now, txBuf[], txLen) == 1);
    assert(afterCloseSinkCalls == 15);
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
    e.tbl.setEmitSink(null);
}

@("TCP: busy RST retry waits for its deadline across RTO expiry")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.close(cli, 2000, txBuf[], txLen) == SocketError.ok);
    assert(e.tbl.activeRingsCount() == 1);

    afterCloseSinkCalls = 0;
    afterCloseSinkLastFlags = 0;
    afterCloseSinkBusy = true;
    e.tbl.setEmitSink(&afterCloseSink);
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, iss + 2, TCP_ACK | TCP_PSH, 16384,
            cast(const(ubyte)[]) "x", frame[]);
    assert(flen > 0);

    // The RTO deadline was 3000. This refused reset arms persist for 3002.
    assert(e.tbl.ingest(frame[0 .. flen], 3001, txBuf[]) == 0);
    assert(afterCloseSinkCalls == 1);
    assert(e.tbl.activeRingsCount() == 1);

    // Same-timestamp ticks must not bypass the 1 ms retry deadline.
    e.tbl.tickTimers(3001, txBuf[], txLen);
    assert(afterCloseSinkCalls == 1);
    e.tbl.tickTimers(3001, txBuf[], txLen);
    assert(afterCloseSinkCalls == 1);
    assert(e.tbl.activeRingsCount() == 1);

    assert(e.tbl.tickTimers(3002, txBuf[], txLen) == 1);
    assert(afterCloseSinkCalls == 2);
    assert(e.tbl.activeRingsCount() == 1);
    afterCloseSinkBusy = false;
    assert(e.tbl.tickTimers(3003, txBuf[], txLen) == 1);
    assert(afterCloseSinkCalls == 3);
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
    e.tbl.setEmitSink(null);
}

@("TCP: RTO firing precedes overdue connection-establishment expiry")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.connect(cli, e.localIp, 8099, 1000, txBuf[], txLen) == SocketError.wouldBlock);

    // Jump beyond both deadlines. The model runs RTO first, so this
    // call retransmits once and leaves the expired connection timer.
    assert(e.tbl.tickTimers(128000, txBuf[], txLen) == 1 && txLen == 58);
    ShimTimers t;
    assert(e.tbl.timersOf(cli, t) && t.rexmtArmed && t.connEstArmed);

    // The same-stamp drain runs timer_tt_conn_est_1 next. It closes
    // SYN_SENT with a latched timeout and emits no segment.
    assert(e.tbl.tickTimers(128000, txBuf[], txLen) == 1 && txLen == 0);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSED);
    assert(e.tbl.softError(cli) == SocketError.timeout);
    assert(e.tbl.activeTimersCount() == 0);
    assert(e.tbl.timersOf(cli, t) && !t.rexmtArmed && !t.connEstArmed);
}

@("posix_netsock bridge: type flags, SO_ERROR sign, and EINPROGRESS")
unittest
{
    // socket(2) type decode (ticket aa8a280569): the low nibble
    // selects the type; SOCK_NONBLOCK (0x800) and SOCK_CLOEXEC
    // (0x80000) must not flip a stream socket into the UDP table.
    SocketType kind;
    assert(socketTypeOf(1, kind) && kind == SocketType.stream);
    assert(socketTypeOf(2, kind) && kind == SocketType.dgram);
    assert(socketTypeOf(1 | 0x800, kind) && kind == SocketType.stream);
    assert(socketTypeOf(2 | 0x80000, kind) && kind == SocketType.dgram);
    assert(socketTypeOf((1 | 0x800) | 0x80000, kind) && kind == SocketType.stream);
    assert(!socketTypeOf(0, kind)); // UNSPEC
    assert(!socketTypeOf(3, kind)); // RAW
    assert(!socketTypeOf(4, kind)); // RDM
    assert(!socketTypeOf(5, kind)); // SEQPACKET
    assert(socketTypeOf(1 | 0xf0, kind) && kind == SocketType.stream); // high garbage masked

    // The SO_ERROR channel carries a positive errno value, never a
    // negated one; the call-status channel keeps the negative form.
    assert(errnoOf(SocketError.ok) == 0);
    assert(errnoOf(SocketError.wouldBlock) == 11); // EAGAIN
    assert(errnoOf(SocketError.connRefused) == 111);
    assert(errnoOf(SocketError.timeout) == 110);
    assert(errnoOf(SocketError.closed) == 107); // ENOTCONN
    assert(errOf(SocketError.ok) == 0);
    assert(errOf(SocketError.connRefused) == -111);
    assert(errOf(SocketError.wouldBlock) == -11);

    // Non-blocking connect(2): an in-flight handshake reports
    // EINPROGRESS, every other outcome keeps the call-status sign.
    assert(connectErrOf(SocketError.wouldBlock) == -115);
    assert(connectErrOf(SocketError.ok) == 0);
    assert(connectErrOf(SocketError.connRefused) == -111);
    assert(connectErrOf(SocketError.timeout) == -110);
}

@("TCP: two slots expiring at the same ms deliver two frames, not one overwrite")
unittest
{
    // Ticket 56c8220c08: tickTimers must return after one emitted
    // frame so a concurrent expiry in another slot cannot overwrite
    // a frame the caller has not transmitted yet.
    static ShimEnv e;
    assert(e.setup());
    int cli1 = e.tbl.socket(SocketType.stream);
    int cli2 = e.tbl.socket(SocketType.stream);
    ubyte[1514] txBuf;
    size_t txLen;

    // Both connects start at 1000: both arm the SYN retransmit at
    // the same 2000 deadline (RFC initial RTO, ticket 8da92f8137), so
    // one tick sees two due slots.
    assert(e.tbl.connect(cli1, e.localIp, 8099, 1000, txBuf[], txLen) == SocketError.wouldBlock);
    assert(e.tbl.connect(cli2, e.localIp, 8099, 1000, txBuf[], txLen) == SocketError.wouldBlock);
    ShimTimers t;
    assert(e.tbl.timersOf(cli1, t) && t.rexmtDeadline == 2000);
    assert(e.tbl.timersOf(cli2, t) && t.rexmtDeadline == 2000);

    // First call: the earlier descriptor retransmits its SYN.
    assert(e.tbl.tickTimers(2000, txBuf[], txLen) == 1);
    assert(txLen == 58);
    ubyte[1514] f1;
    f1[0 .. txLen] = txBuf[0 .. txLen];
    uint seq, ack;
    ubyte flags;
    tcpOf(f1[], seq, ack, flags);
    assert((flags & TCP_SYN) != 0);
    immutable ushort p1 = cast(ushort)((cast(uint) f1[34] << 8) | f1[35]);
    assert(p1 == e.tbl.localPortOf(cli1));

    // Second call: the later descriptor's frame is intact, not a
    // copy of the first. The buffers must differ (distinct source
    // ports and checksums).
    assert(e.tbl.tickTimers(2000, txBuf[], txLen) == 1);
    assert(txLen == 58);
    ubyte[1514] f2;
    f2[0 .. txLen] = txBuf[0 .. txLen];
    tcpOf(f2[], seq, ack, flags);
    assert((flags & TCP_SYN) != 0);
    immutable ushort p2 = cast(ushort)((cast(uint) f2[34] << 8) | f2[35]);
    assert(p2 == e.tbl.localPortOf(cli2) && p2 != p1);
    assert(f1[0 .. 58] != f2[0 .. 58]);

    // Each slot backed off its own timer from its own retransmit.
    // Unmeasured SYN repeats double on the 1 s base (ticket b74518d85d).
    assert(e.tbl.timersOf(cli1, t) && t.rexmtShift == 1 && t.rexmtDeadline == 4000);
    assert(e.tbl.timersOf(cli2, t) && t.rexmtShift == 1 && t.rexmtDeadline == 4000);

    // Both firings done: the same stamp now reports nothing due.
    assert(e.tbl.tickTimers(2000, txBuf[], txLen) == 0 && txLen == 0);
}

@("bbr pacing: a burst waits for the schedule, then flushes in order")
unittest
{
    // Ticket e8a828d3b3: with bbr selected, the runtime send path
    // books every data segment in the pacing schedule and holds a
    // flush until the virtual clock reaches the booked tick. Ticks
    // are 1 ms. Startup gain 46/16 at BtlBw 375_000 paces at
    // 1_078_125 bytes/s, so a 682-byte release waits one tick.
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    assert(e.tbl.congestionAlgo() == CongestionAlgo.newReno); // default: unpaced
    e.tbl.congestion(CongestionAlgo.bbr);
    assert(e.tbl.congestionAlgo() == CongestionAlgo.bbr);
    assert(e.tbl.pacingBtlBw(cli, 375_000));
    assert(e.tbl.pacingNextTickOf(cli) == 0); // open schedule

    ubyte[1514] txBuf;
    size_t wrote, txLen;
    ubyte[682] block;
    block[] = 7;

    // Release 1 uses the idle credit: out at once, schedule booked
    // to the same tick.
    assert(e.tbl.send(cli, block[], 2000, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 682 && txLen == 54 + 682);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1);
    assert(e.tbl.pacingNextTickOf(cli) == 2000);

    // Release 2 arrives at the booked tick: out, and the schedule
    // closes until 2001 (682_000 milli-bytes of credit at
    // 1_078_125/s costs one whole tick).
    assert(e.tbl.send(cli, block[], 2000, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 682 && txLen == 54 + 682);
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 683); // in order behind release 1
    assert(e.tbl.pacingNextTickOf(cli) == 2001);

    // Release 3 is booked but the schedule is closed at 2000: the
    // bytes are consumed into the ring and no frame goes out.
    assert(e.tbl.send(cli, block[], 2000, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 682 && txLen == 0);
    assert(e.tbl.pacingNextTickOf(cli) == 2001);

    // A flush trigger below the booked tick still holds the burst.
    ubyte[1] empty;
    assert(e.tbl.send(cli, empty[0 .. 0], 2000, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 0 && txLen == 0);

    // The clock reaches pacingNextTick: the held segment flushes,
    // in order behind the first two.
    assert(e.tbl.send(cli, empty[0 .. 0], 2001, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 0 && txLen == 54 + 682);
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1365);
    assert(e.tbl.pacingNextTickOf(cli) == 2002);
}

@("newReno and cubic stay unpaced")
unittest
{
    // The window controllers carry the same sends with no schedule:
    // every release goes out at the same timestamp.
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    e.tbl.congestion(CongestionAlgo.cubic);
    e.tbl.pacingBtlBw(cli, 375_000); // set anyway: cubic must ignore it

    ubyte[1514] txBuf;
    size_t wrote, txLen;
    ubyte[682] block;
    block[] = 7;
    foreach (i; 0 .. 3)
    {
        assert(e.tbl.send(cli, block[], 2000, txBuf[], wrote, txLen) == SocketError.ok);
        assert(wrote == 682 && txLen == 54 + 682); // no hold
        uint seq, ack;
        ubyte flags;
        tcpOf(txBuf[], seq, ack, flags);
        assert(seq == iss + 1 + i * 682);
    }
    assert(e.tbl.pacingNextTickOf(cli) == 0); // unpaced: schedule open
}

// ---------------------------------------------------------------------------
// Hostile-input policy (Phase 7 Scapy suite, ticket 1b632cfb7c)
// ---------------------------------------------------------------------------

/// RFC 7323 timestamp option block, NOP-padded to the four-byte
/// boundary (data offset becomes 8).
private ubyte[12] tsOpt(uint tsval) pure @nogc nothrow
{
    return [
        8, 10, cast(ubyte)(tsval >> 24), cast(ubyte)(tsval >> 16),
        cast(ubyte)(tsval >> 8), cast(ubyte) tsval, 0, 0, 0, 0, 1, 1
    ];
}

/// Establish a child over the wire: SYN, SYN,ACK, ACK. Returns the
/// accepted descriptor; `iss` carries the stack initial number. The
/// peer base sequence number is 1000 on sport `sport`.
private int wireEstablish(ref ShimEnv e, int srv, ulong t0, out uint iss, ushort sport)
{
    ubyte[1514] f, r;
    size_t n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, sport,
            80, 1000, 0, TCP_SYN, 4096, null, f[]);
    assert(n > 0);
    size_t rn = e.tbl.ingest(f[0 .. n], t0, r[]);
    assert(rn > 0);
    uint qseq, qack;
    ubyte qflags;
    tcpOf(r[0 .. rn], qseq, qack, qflags);
    assert(qflags == (TCP_SYN | TCP_ACK) && qack == 1001);
    iss = qseq;
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, sport, 80,
            1001, iss + 1, TCP_ACK, 4096, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], t0 + 1, r[]) == 0); // ACK is not answered
    int acc;
    ubyte[4] pip;
    ushort pport;
    assert(e.tbl.accept(srv, acc, pip, pport) == SocketError.ok);
    TcpState st;
    assert(e.tbl.stateOf(acc, st) && st == TcpState.ESTABLISHED);
    return acc;
}

/// Open a listener on port 80 with the standard backlog.
private int listenSrv(ref ShimEnv e)
{
    int srv = e.tbl.socket(SocketType.stream);
    assert(srv >= 0);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 4) == SocketError.ok);
    return srv;
}

@("TCP shim: RFC 5961 RST placement (ticket f65db2b4ed)")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int srv = listenSrv(e);
    uint iss;
    int acc = wireEstablish(e, srv, 10, iss, 30000);
    ubyte[1514] f, r;
    TcpState st;

    // Off-window RST: silent discard, the connection stays alive.
    size_t n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30000,
            80, 1001 + 100000, iss + 1, TCP_RST | TCP_ACK, 4096, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 20, r[]) == 0);
    assert(e.tbl.stateOf(acc, st) && st == TcpState.ESTABLISHED);

    // In-window RST off the edge: one challenge ACK, no state change.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30000, 80,
            1005, iss + 1, TCP_RST | TCP_ACK, 4096, null, f[]);
    size_t rn = e.tbl.ingest(f[0 .. n], 30, r[]);
    assert(rn > 0);
    uint qseq, qack;
    ubyte qflags;
    tcpOf(r[0 .. rn], qseq, qack, qflags);
    assert(qflags == TCP_ACK && qseq == iss + 1 && qack == 1001);
    assert(e.tbl.stateOf(acc, st) && st == TcpState.ESTABLISHED);

    // RST at the exact next octet: reset, and no frame answers a RST.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30000, 80,
            1001, iss + 1, TCP_RST | TCP_ACK, 4096, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 40, r[]) == 0);
    assert(e.tbl.stateOf(acc, st) && st == TcpState.CLOSED);
}

@("TCP shim: non-unicast probes and SYN+FIN drop before lookup (tickets 2aa4de0971, ae42848824)")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int srv = listenSrv(e);
    assert(srv >= 0);
    ubyte[1514] f, r;
    static immutable ubyte[4] bcast = [10, 0, 2, 255]; // directed broadcast
    static immutable ubyte[4] mcast = [224, 0, 0, 5]; // link-local multicast

    // SYN+FIN at the listener: silent, no child opens.
    size_t n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30000,
            80, 1000, 0, TCP_SYN | TCP_FIN, 4096, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 10, r[]) == 0);
    assert(e.tbl.backlogWaiting(srv) == 0);

    // Directed-broadcast probes: silence on the listener and the closed port.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, bcast, 30001, 80, 1000,
            0, TCP_SYN, 4096, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 11, r[]) == 0);
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, bcast, 30002, 8099, 7,
            7, TCP_ACK, 4096, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 12, r[]) == 0);

    // Multicast probe: silence.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, mcast, 30003, 80, 1000,
            0, TCP_SYN, 4096, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 13, r[]) == 0);

    // Unicast is still fully processed: SYN,ACK on the listener, RST on
    // the closed port. The silences above are policy, not a dead stack.
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30004, 80,
            1000, 0, TCP_SYN, 4096, null, f[]);
    size_t rn = e.tbl.ingest(f[0 .. n], 14, r[]);
    assert(rn > 0);
    uint qseq, qack;
    ubyte qflags;
    tcpOf(r[0 .. rn], qseq, qack, qflags);
    assert(qflags == (TCP_SYN | TCP_ACK));
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30005, 8099,
            7, 7, TCP_ACK, 4096, null, f[]);
    rn = e.tbl.ingest(f[0 .. n], 15, r[]);
    assert(rn > 0);
    tcpOf(r[0 .. rn], qseq, qack, qflags);
    assert((qflags & TCP_RST) != 0);
}

@("TCP shim: PAWS on receive, stale drop and wrap accept (ticket f206c3baa3)")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    uint iss;
    int acc = wireEstablish(e, listenSrv(e), 10, iss, 30000);
    ubyte[1514] f, r;

    // New timestamp: accepted, the recent window opens on it. The
    // first segment's ACK is deferred (ticket 85f7fd8cdb), so no frame
    // emits. Acceptance shows in the delayed-ACK state.
    auto o1 = tsOpt(1000);
    size_t n = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp,
            30000, 80, 1001, iss + 1, TCP_PSH | TCP_ACK, 4096, o1[],
            cast(const(ubyte)[]) "one", f[]);
    assert(e.tbl.ingest(f[0 .. n], 20, r[]) == 0);
    ShimTimers pa;
    assert(e.tbl.timersOf(acc, pa) && pa.pendingAck && pa.delackDeadline == 220);

    // Older timestamp: the whole segment drops.
    auto o2 = tsOpt(500);
    n = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp, 30000,
            80, 1004, iss + 1, TCP_PSH | TCP_ACK, 4096, o2[], cast(const(ubyte)[]) "old", f[]);
    assert(e.tbl.ingest(f[0 .. n], 30, r[]) == 0);

    // Younger again: accepted at the held rcv_nxt.
    auto o3 = tsOpt(1001);
    n = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp, 30000,
            80, 1004, iss + 1, TCP_PSH | TCP_ACK, 4096, o3[], cast(const(ubyte)[]) "new", f[]);
    assert(e.tbl.ingest(f[0 .. n], 40, r[]) > 0);

    // Wrap case on a fresh connection: 0xFFFF_FFF0 first, then
    // 0x0000_0020. The newer modular value must accept. The first
    // segment's ACK defers. Acceptance shows in the delayed-ACK state.
    static ShimEnv w;
    assert(w.setup());
    uint wiss;
    int wacc = wireEstablish(w, listenSrv(w), 10, wiss, 30000);
    auto o4 = tsOpt(0xFFFF_FFF0);
    n = makeTcpFrameOpts(w.localMac, w.localMac, w.peerIp, w.localIp, 30000,
            80, 1001, wiss + 1, TCP_PSH | TCP_ACK, 4096, o4[], cast(const(ubyte)[]) "hi", f[]);
    assert(w.tbl.ingest(f[0 .. n], 20, r[]) == 0);
    ShimTimers wp;
    assert(w.tbl.timersOf(wacc, wp) && wp.pendingAck);
    auto o5 = tsOpt(0x0000_0020);
    n = makeTcpFrameOpts(w.localMac, w.localMac, w.peerIp, w.localIp, 30000,
            80, 1003, wiss + 1, TCP_PSH | TCP_ACK, 4096, o5[], cast(const(ubyte)[]) "lo", f[]);
    assert(w.tbl.ingest(f[0 .. n], 30, r[]) > 0); // newer past the wrap
}

/// The pinned MSS option bytes every SYN and SYN,ACK carries.
private immutable ubyte[4] pinnedMssOption = [2, 4, 0x05, 0xB4];

/// The TCP option bytes of a frame, or null when the header carries
/// none. The offset follows the wire IHL fields, so option frames
/// parse correctly.
private const(ubyte)[] tcpOptionsOf(const(ubyte)[] frame) pure @nogc nothrow
{
    immutable size_t ipHlen = cast(size_t)((frame[ETH_HLEN] & 0x0F) * 4);
    immutable size_t tcpOff = ETH_HLEN + ipHlen;
    immutable size_t tcpHlen = cast(size_t)((frame[tcpOff + 12] >> 4) * 4);
    if (tcpHlen <= TCP_HLEN_MIN)
        return null;
    return frame[tcpOff + TCP_HLEN_MIN .. tcpOff + tcpHlen];
}

private ushort tcpWindowOf(const(ubyte)[] frame) pure @nogc nothrow
{
    immutable size_t off = ETH_HLEN + IPV4_HLEN_MIN;
    return cast(ushort)((cast(uint) frame[off + 14] << 8) | frame[off + 15]);
}

@("SocketLimits: RuntimeLimits opens > 8 concurrent TCP sockets and transfers > 2048 bytes")
unittest
{
    static struct LargeEnv
    {
    @safe @nogc nothrow:
        Ipv4Stack stack;
        UdpEndpointT!RuntimeLimits udp;
        TcpEndpointT!RuntimeLimits tcp;
        SocketTableT!RuntimeLimits tbl;
        static immutable ubyte[4] localIp = [10, 0, 2, 15];
        static immutable ubyte[4] peerIp = [10, 0, 2, 2];
        static immutable ubyte[6] localMac = [
            0x52, 0x54, 0x00, 0x12, 0x34, 0x56
        ];

        bool setup()
        {
            Ipv4Config cfg;
            cfg.localIp = localIp;
            cfg.netmask = [255, 255, 255, 0];
            cfg.gateway = peerIp;
            cfg.localMac = localMac;
            if (!stack.init(cfg))
                return false;
            stack.arp.update(localIp, localMac, 1);
            stack.arp.update(peerIp, localMac, 1);
            return tbl.link(&stack, &udp, &tcp);
        }
    }

    // Store large RuntimeLimits table in BSS rather than on the stack.
    static LargeEnv e;
    assert(LargeEnv.sizeof > 100_000);
    assert(e.setup());
    assert(e.tbl.activeRingsCount() == 0);

    int srv = e.tbl.socket(SocketType.stream);
    assert(srv >= 0);
    assert(e.tbl.bind(srv, e.localIp, 8080) == SocketError.ok);
    assert(e.tbl.listen(srv, 32) == SocketError.ok);
    // An idle LISTEN socket holds zero RX or TX ring slots.
    assert(e.tbl.activeRingsCount() == 0);

    static ubyte[1514][8] replyBufs;
    void feedAny(const(ubyte)[] frame, ulong nowMs, int depth)
    {
        if (frame.length == 0 || depth <= 0 || depth >= cast(int) replyBufs.length)
            return;
        size_t rn = e.tbl.ingest(frame, nowMs, replyBufs[depth][]);
        if (rn > 0)
            feedAny(replyBufs[depth][0 .. rn], nowMs + 1, depth - 1);
    }

    int[16] clients;
    int[16] accepted;
    ubyte[1514] txBuf, reply;
    size_t txLen;

    foreach (i; 0 .. 16)
    {
        clients[i] = e.tbl.socket(SocketType.stream);
        assert(clients[i] >= 0);
        assert(e.tbl.connect(clients[i], e.localIp, 8080, 100 + i * 10, txBuf[],
                txLen) == SocketError.wouldBlock);
        assert(txLen > 0);
        feedAny(txBuf[0 .. txLen], 100 + i * 10, 4);

        int newFd;
        ubyte[4] pip;
        ushort pport;
        assert(e.tbl.accept(srv, newFd, pip, pport) == SocketError.ok);
        accepted[i] = newFd;
        TcpState cst, sst;
        assert(e.tbl.stateOf(clients[i], cst) && cst == TcpState.ESTABLISHED);
        assert(e.tbl.stateOf(accepted[i], sst) && sst == TcpState.ESTABLISHED);
    }
    // 16 clients + 16 accepted peers exceed TestLimits (maxTcp == 8).
    assert(e.tbl.activeRingsCount() == 32);

    // Transfer 4096 bytes (> 2048) on pair 0 and read all bytes back.
    ubyte[1024] sendChunk, recvChunk;
    size_t totalRead = 0;
    foreach (blk; 0 .. 4)
    {
        foreach (k; 0 .. sendChunk.length)
            sendChunk[k] = cast(ubyte)((blk * 37 + k) & 0xFF);
        size_t wrote;
        assert(e.tbl.send(clients[0], sendChunk[], 1000 + blk * 10, txBuf[],
                wrote, txLen) == SocketError.ok);
        assert(wrote == 1024 && txLen > 0);
        feedAny(txBuf[0 .. txLen], 1001 + blk * 10, 3);
        size_t got;
        assert(e.tbl.recv(accepted[0], recvChunk[], got) == SocketError.ok);
        assert(got == 1024);
        foreach (k; 0 .. got)
            assert(recvChunk[k] == sendChunk[k]);
        totalRead += got;
    }
    assert(totalRead == 4096);

    // Close all 16 pairs through FIN exchange and release every ring slot.
    foreach (i; 0 .. 16)
    {
        assert(e.tbl.close(clients[i], 2000 + i * 20, txBuf[], txLen) == SocketError.ok);
        if (txLen > 0)
            feedAny(txBuf[0 .. txLen], 2001 + i * 20, 4);
        assert(e.tbl.close(accepted[i], 2010 + i * 20, txBuf[], txLen) == SocketError.ok);
        if (txLen > 0)
            feedAny(txBuf[0 .. txLen], 2011 + i * 20, 4);
    }
    assert(e.tbl.activeRingsCount() == 0);
}

@("SocketLimits: advertised TCP window clamps at 65535 for large rings")
unittest
{
    enum SocketLimits BigRxLimits = SocketLimits(2, 2, 1, 1024, 131072, 4);
    static struct BigRxEnv
    {
    @safe @nogc nothrow:
        Ipv4Stack stack;
        UdpEndpointT!BigRxLimits udp;
        TcpEndpointT!BigRxLimits tcp;
        SocketTableT!BigRxLimits tbl;
        static immutable ubyte[4] localIp = [10, 0, 2, 15];
        static immutable ubyte[4] peerIp = [10, 0, 2, 2];
        static immutable ubyte[6] localMac = [
            0x52, 0x54, 0x00, 0x12, 0x34, 0x56
        ];

        bool setup()
        {
            Ipv4Config cfg;
            cfg.localIp = localIp;
            cfg.netmask = [255, 255, 255, 0];
            cfg.gateway = peerIp;
            cfg.localMac = localMac;
            if (!stack.init(cfg))
                return false;
            stack.arp.update(localIp, localMac, 1);
            stack.arp.update(peerIp, localMac, 1);
            return tbl.link(&stack, &udp, &tcp);
        }
    }

    static BigRxEnv e;
    assert(e.setup());

    // Active SYN clamps 131072-byte free ring to 65535.
    int cli = e.tbl.socket(SocketType.stream);
    ubyte[1514] txBuf, f;
    size_t txLen;
    assert(e.tbl.connect(cli, e.peerIp, 8099, 10, txBuf[], txLen) == SocketError.wouldBlock);
    assert(txLen > 0);
    assert(tcpWindowOf(txBuf[0 .. txLen]) == 65535);
    assert(e.tbl.close(cli, 20, txBuf[], txLen) == SocketError.ok);

    // Passive SYN|ACK and data ACK also clamp at 65535.
    static BigRxEnv s;
    assert(s.setup());
    int srv = s.tbl.socket(SocketType.stream);
    assert(s.tbl.bind(srv, s.localIp, 8080) == SocketError.ok);
    assert(s.tbl.listen(srv, 1) == SocketError.ok);
    size_t fn = makeTcpFrame(s.localMac, s.localMac, s.peerIp, s.localIp,
            31000, 8080, 5000, 0, TCP_SYN, 4096, null, f[]);
    size_t rn = s.tbl.ingest(f[0 .. fn], 30, txBuf[]);
    assert(rn > 0);
    assert(tcpWindowOf(txBuf[0 .. rn]) == 65535);

    uint iss, ack;
    ubyte flags;
    tcpOf(txBuf[0 .. rn], iss, ack, flags);
    fn = makeTcpFrame(s.localMac, s.localMac, s.peerIp, s.localIp, 31000, 8080,
            5001, iss + 1, TCP_ACK, 4096, null, f[]);
    assert(s.tbl.ingest(f[0 .. fn], 40, txBuf[]) == 0);
    ubyte[100] payload;
    payload[] = 0x41;
    fn = makeTcpFrame(s.localMac, s.localMac, s.peerIp, s.localIp, 31000, 8080,
            5001, iss + 1, TCP_PSH | TCP_ACK, 4096, payload[], f[]);
    // The first segment's ACK defers (ticket 85f7fd8cdb): the deadline
    // frame carries the clamped window instead of an immediate ACK.
    assert(s.tbl.ingest(f[0 .. fn], 50, txBuf[]) == 0);
    size_t dl;
    assert(s.tbl.tickTimers(250, txBuf[], dl) == 1 && dl > 0);
    assert(tcpWindowOf(txBuf[0 .. dl]) == 65535);
}

@("SocketLimits: osSockHandle storage and PosixGlueOps binding")
unittest
{
    static struct GlueEnv
    {
    @safe @nogc nothrow:
        Ipv4Stack stack;
        UdpEndpointT!RuntimeLimits udp;
        TcpEndpointT!RuntimeLimits tcp;
        SocketTableT!RuntimeLimits tbl;
        static immutable ubyte[4] localIp = [10, 0, 2, 15];
        static immutable ubyte[4] peerIp = [10, 0, 2, 2];
        static immutable ubyte[6] localMac = [
            0x52, 0x54, 0x00, 0x12, 0x34, 0x56
        ];

        bool setup()
        {
            Ipv4Config cfg;
            cfg.localIp = localIp;
            cfg.netmask = [255, 255, 255, 0];
            cfg.gateway = peerIp;
            cfg.localMac = localMac;
            if (!stack.init(cfg))
                return false;
            stack.arp.update(localIp, localMac, 1);
            stack.arp.update(peerIp, localMac, 1);
            return tbl.link(&stack, &udp, &tcp);
        }
    }

    static GlueEnv e;
    assert(e.setup());
    assert(e.tbl.osSockHandleOf(-1) is null);

    int ufd = e.tbl.socket(SocketType.dgram);
    int tfd = e.tbl.socket(SocketType.stream);
    assert(ufd >= 0 && tfd >= 0);

    int dummyUdp = 1;
    int dummyTcp = 2;
    void* udpPtr = (() @trusted => cast(void*)&dummyUdp)();
    void* tcpPtr = (() @trusted => cast(void*)&dummyTcp)();
    assert(e.tbl.setOsSockHandle(ufd, udpPtr));
    assert(e.tbl.setOsSockHandle(tfd, tcpPtr));
    assert(e.tbl.osSockHandleOf(ufd) == udpPtr);
    assert(e.tbl.osSockHandleOf(tfd) == tcpPtr);

    bindGlueTableT!RuntimeLimits(&e.tbl);
    assert(glueFcntlSetFl(ufd, 0) == 0);
    assert(glueFcntlSetFl(tfd, 0) == 0);
    assert(gluePollOne(ufd) == POLL_OUT);
    assert(glueEpollEvents(ufd) == EPOLL_OUT);

    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.close(ufd, 10, txBuf[], txLen) == SocketError.ok);
    assert(e.tbl.close(tfd, 10, txBuf[], txLen) == SocketError.ok);
    assert(e.tbl.osSockHandleOf(ufd) is null);
    assert(e.tbl.osSockHandleOf(tfd) is null);
    assert(glueFcntlSetFl(tfd, 0) == -E_BADF);
    assert(gluePollOne(tfd) == POLL_NVAL);
    bindGlueTable(null);
}

@("TIME_WAIT: table recycling, pickTcpPort skip, and 2MSL expiry")
unittest
{
    // Part 1: table capacity maxTimeWait == 2 recycles oldest entry.
    enum SocketLimits SmallTwLimits = SocketLimits(2, 4, 2, 2048, 2048, 2);
    static struct TwEnv
    {
    @safe @nogc nothrow:
        Ipv4Stack stack;
        UdpEndpointT!SmallTwLimits udp;
        TcpEndpointT!SmallTwLimits tcp;
        SocketTableT!SmallTwLimits tbl;
        static immutable ubyte[4] localIp = [10, 0, 2, 15];
        static immutable ubyte[4] peerIp = [10, 0, 2, 2];
        static immutable ubyte[6] localMac = [
            0x52, 0x54, 0x00, 0x12, 0x34, 0x56
        ];

        bool setup()
        {
            Ipv4Config cfg;
            cfg.localIp = localIp;
            cfg.netmask = [255, 255, 255, 0];
            cfg.gateway = peerIp;
            cfg.localMac = localMac;
            if (!stack.init(cfg))
                return false;
            stack.arp.update(localIp, localMac, 1);
            stack.arp.update(peerIp, localMac, 1);
            return tbl.link(&stack, &udp, &tcp);
        }
    }

    static TwEnv tw;
    assert(tw.setup());
    ubyte[1514] f, r;

    void makeTimeWait(ushort lport, ulong t0)
    {
        int cli = tw.tbl.socket(SocketType.stream);
        assert(cli >= 0);
        assert(tw.tbl.bind(cli, tw.localIp, lport) == SocketError.ok);
        size_t txLen;
        assert(tw.tbl.connect(cli, tw.peerIp, 8099, t0, f[], txLen) == SocketError.wouldBlock);
        uint iss, ack;
        ubyte fl;
        tcpOf(f[0 .. txLen], iss, ack, fl);
        size_t fn = makeTcpFrame(tw.localMac, tw.localMac, tw.peerIp,
                tw.localIp, 8099, lport, 50000, iss + 1, TCP_SYN | TCP_ACK, 4096, null, f[]);
        assert(tw.tbl.ingest(f[0 .. fn], t0 + 1, r[]) > 0);
        assert(tw.tbl.close(cli, t0 + 2, f[], txLen) == SocketError.ok);
        assert(tw.tbl.activeRingsCount() == 1);
        // Peer ACKs FIN and sends peer FIN+ACK -> descriptor and ring release.
        fn = makeTcpFrame(tw.localMac, tw.localMac, tw.peerIp, tw.localIp,
                8099, lport, 50001, iss + 2, TCP_ACK, 4096, null, f[]);
        assert(tw.tbl.ingest(f[0 .. fn], t0 + 3, r[]) == 0);
        fn = makeTcpFrame(tw.localMac, tw.localMac, tw.peerIp, tw.localIp,
                8099, lport, 50001, iss + 2, TCP_FIN | TCP_ACK, 4096, null, f[]);
        assert(tw.tbl.ingest(f[0 .. fn], t0 + 4, r[]) > 0);
        assert(tw.tbl.activeRingsCount() == 0);
    }

    makeTimeWait(50001, 100);
    assert(tw.tbl.timeWaitCount() == 1);
    makeTimeWait(50002, 200);
    assert(tw.tbl.timeWaitCount() == 2);
    makeTimeWait(50003, 300);
    assert(tw.tbl.timeWaitCount() == 2);

    // Port 50001 had the oldest expireMs (104 + 60000), so it was evicted to RST.
    size_t fn = makeTcpFrame(tw.localMac, tw.localMac, tw.peerIp, tw.localIp,
            8099, 50001, 50001, 1002, TCP_FIN | TCP_ACK, 4096, null, f[]);
    size_t rn = tw.tbl.ingest(f[0 .. fn], 400, r[]);
    assert(rn > 0);
    uint seq, ack;
    ubyte fl;
    tcpOf(r[0 .. rn], seq, ack, fl);
    assert((fl & TCP_RST) != 0);

    // Port 50002 stays in TIME_WAIT and re-ACKs with window 0.
    fn = makeTcpFrame(tw.localMac, tw.localMac, tw.peerIp, tw.localIp, 8099,
            50002, 50001, 2002, TCP_FIN | TCP_ACK, 4096, null, f[]);
    rn = tw.tbl.ingest(f[0 .. fn], 410, r[]);
    assert(rn > 0);
    tcpOf(r[0 .. rn], seq, ack, fl);
    assert(fl == TCP_ACK && tcpWindowOf(r[0 .. rn]) == 0);

    // Part 2: pickTcpPort skips an active TIME_WAIT ephemeral port until 2MSL expiry.
    static ShimEnv e;
    assert(e.setup());
    int c1 = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, c1, 10, 4096, iss);
    immutable ushort p1 = e.tbl.localPortOf(c1);
    assert(p1 == 49152);
    size_t txLen;
    assert(e.tbl.close(c1, 20, f[], txLen) == SocketError.ok);
    fn = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp, 8099, p1,
            40001, iss + 2, TCP_FIN | TCP_ACK, 4096, null, f[]);
    assert(e.tbl.ingest(f[0 .. fn], 25, r[]) > 0);
    assert(e.tbl.timeWaitCount() == 1);

    // Wrap the ephemeral cursor back to p1 (range is 49152..65535 = 16384 ports).
    foreach (_; 0 .. 16383)
    {
        int tmp = e.tbl.socket(SocketType.stream);
        assert(tmp >= 0);
        assert(e.tbl.bind(tmp, e.localIp, 0) == SocketError.ok);
        assert(e.tbl.close(tmp, 30, f[], txLen) == SocketError.ok);
    }
    int c2 = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(c2, e.localIp, 0) == SocketError.ok);
    // p1 is still in TIME_WAIT, so pickTcpPort must skip 49152 and choose 49153.
    assert(e.tbl.localPortOf(c2) == 49153);
    assert(e.tbl.close(c2, 30, f[], txLen) == SocketError.ok);

    // Expire 2MSL silently with tickTimers, then wrap back and reuse 49152.
    assert(e.tbl.tickTimers(25 + TCPTV_2MSL_TICKS, f[], txLen) == 0 && txLen == 0);
    assert(e.tbl.timeWaitCount() == 0);
    foreach (_; 0 .. 16382)
    {
        int tmp = e.tbl.socket(SocketType.stream);
        assert(e.tbl.bind(tmp, e.localIp, 0) == SocketError.ok);
        assert(e.tbl.close(tmp, 30, f[], txLen) == SocketError.ok);
    }
    int c3 = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(c3, e.localIp, 0) == SocketError.ok);
    assert(e.tbl.localPortOf(c3) == 49152);
}

@("TIME_WAIT: PAWS blocks stale SYN reuse without dropping entry")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int srv = listenSrv(e);
    uint iss;
    int acc = wireEstablish(e, srv, 10, iss, 30000);
    ubyte[1514] f, r;

    // Open PAWS window with tsval 1000, then close into TIME_WAIT. The
    // first segment's ACK defers (ticket 85f7fd8cdb): no frame emits.
    auto o1 = tsOpt(1000);
    size_t fn = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp,
            30000, 80, 1001, iss + 1, TCP_PSH | TCP_ACK, 4096, o1[],
            cast(const(ubyte)[]) "ok", f[]);
    assert(e.tbl.ingest(f[0 .. fn], 20, r[]) == 0);
    // Drain unread RX data so close() sends FIN into TIME_WAIT instead of RST.
    ubyte[8] rxTmp;
    size_t rxN;
    assert(e.tbl.recv(acc, rxTmp[], rxN) == SocketError.ok && rxN == 2);
    size_t txLen;
    assert(e.tbl.close(acc, 30, f[], txLen) == SocketError.ok);
    fn = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30000, 80,
            1003, iss + 2, TCP_FIN | TCP_ACK, 4096, null, f[]);
    assert(e.tbl.ingest(f[0 .. fn], 35, r[]) > 0);
    assert(e.tbl.timeWaitCount() == 1);

    // Stale TS (500 < 1000) with higher SYN seq is blocked and keeps TIME_WAIT.
    auto oOld = tsOpt(500);
    fn = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp, 30000,
            80, 2000, 0, TCP_SYN, 4096, oOld[], null, f[]);
    assert(e.tbl.ingest(f[0 .. fn], 40, r[]) == 0);
    assert(e.tbl.timeWaitCount() == 1);
    assert(e.tbl.backlogWaiting(srv) == 0);

    // Younger TS (1001 > 1000) with higher SYN seq clears TIME_WAIT and opens child.
    auto oNew = tsOpt(1001);
    fn = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp, 30000,
            80, 2000, 0, TCP_SYN, 4096, oNew[], null, f[]);
    size_t rn = e.tbl.ingest(f[0 .. fn], 45, r[]);
    assert(rn > 0);
    uint qseq, qack;
    ubyte qfl;
    tcpOf(r[0 .. rn], qseq, qack, qfl);
    assert(qfl == (TCP_SYN | TCP_ACK) && qack == 2001);
    assert(e.tbl.timeWaitCount() == 0);
    assert(e.tbl.backlogWaiting(srv) == 1);
}

// ---------------------------------------------------------------------------
// Delayed ACK (ticket 85f7fd8cdb)
// ---------------------------------------------------------------------------

@("TCP: a deferred data ACK rides the send frame, else the deadline emits it")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    ubyte[8] buf;
    size_t txLen, wrote, n;

    // One in-order data segment: the ACK defers, no frame is emitted.
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, e.tbl.localPortOf(cli), 40001, iss + 1, TCP_PSH | TCP_ACK,
            16384, cast(const(ubyte)[]) "GET ", frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 2000, txBuf[]) == 0);
    ShimTimers t;
    assert(e.tbl.timersOf(cli, t) && t.pendingAck && t.delackArmed && t.delackDeadline == 2200);
    assert(e.tbl.ready(cli) == (READY_READABLE | READY_WRITABLE));
    assert(e.tbl.recv(cli, buf[], n) == SocketError.ok && n == 4);

    // The prompt application send carries the held ACK: one frame total.
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "200 OK", 2001, txBuf[], wrote,
            txLen) == SocketError.ok);
    assert(wrote == 6 && txLen > 0);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == (TCP_PSH | TCP_ACK) && ack == 40005);
    assert(e.tbl.timersOf(cli, t) && !t.pendingAck && !t.delackArmed);

    // Discharged: the old deadline no longer fires.
    assert(e.tbl.tickTimers(2200, txBuf[], txLen) == 0);

    // A second request defers again: the send reset the segment count.
    flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp, 8099,
            e.tbl.localPortOf(cli), 40005, iss + 1, TCP_PSH | TCP_ACK, 16384,
            cast(const(ubyte)[]) "POST", frame[]);
    assert(e.tbl.ingest(frame[0 .. flen], 2300, txBuf[]) == 0);
    assert(e.tbl.timersOf(cli, t) && t.pendingAck && t.delackDeadline == 2500);

    // Application silence past the deadline: the timer emits the bare ACK.
    assert(e.tbl.tickTimers(2499, txBuf[], txLen) == 0);
    assert(e.tbl.tickTimers(2500, txBuf[], txLen) == 1);
    assert(txLen == 54);
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == TCP_ACK && ack == 40009);
    assert(e.tbl.timersOf(cli, t) && !t.pendingAck && !t.delackArmed);
}

@("TCP: a second pending segment and a FIN,ACK answer with an immediate ACK")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    size_t txLen;
    uint seq, ack;
    ubyte flags;

    // First in-order octet defers its ACK (RFC 1122 two-segment rule).
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, e.tbl.localPortOf(cli), 40001, iss + 1, TCP_PSH | TCP_ACK,
            16384, cast(const(ubyte)[]) "A", frame[]);
    assert(e.tbl.ingest(frame[0 .. flen], 3000, txBuf[]) == 0);

    // Second in-order segment: the count reaches the cap, ACK immediately.
    flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp, 8099,
            e.tbl.localPortOf(cli), 40002, iss + 1, TCP_PSH | TCP_ACK, 16384,
            cast(const(ubyte)[]) "B", frame[]);
    assert(e.tbl.ingest(frame[0 .. flen], 3005, txBuf[]) == 54);
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == TCP_ACK && ack == 40003);
    ShimTimers t;
    assert(e.tbl.timersOf(cli, t) && !t.pendingAck && !t.delackArmed);

    // A FIN,ACK answers immediately: delayed ACK never covers a FIN.
    flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp, 8099,
            e.tbl.localPortOf(cli), 40003, iss + 1, TCP_FIN | TCP_ACK, 16384, null, frame[]);
    assert(e.tbl.ingest(frame[0 .. flen], 3010, txBuf[]) == 54);
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == TCP_ACK && ack == 40004);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSE_WAIT);
}

// ---------------------------------------------------------------------------
// Cached timer deadline (ticket 5b38339046)

@("Timer cache: idle polls skip the scan, later timers still fire")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int srv = listenSrv(e);
    uint issA, issB;
    int accA = wireEstablish(e, srv, 10, issA, 30000);
    int accB = wireEstablish(e, srv, 20, issB, 30001);
    ubyte[1514] f, r;
    size_t txLen;

    // The two keep-alive arms set the cached lower bound to the
    // earlier deadline. Idle polls below it return 0.
    ShimTimers ta, tb;
    assert(e.tbl.timersOf(accA, ta) && ta.keepDeadline == 75011);
    assert(e.tbl.timersOf(accB, tb) && tb.keepDeadline == 75021);
    assert(e.tbl.tickTimers(75010, r[], txLen) == 0 && txLen == 0);

    // RST drops accA: its timer clears and the cache keeps the stale
    // lower bound. Only accB stays armed.
    size_t n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30000,
            80, 1001, issA + 1, TCP_RST, 4096, null, f[]);
    e.tbl.ingest(f[0 .. n], 75011, r[]);
    assert(e.tbl.activeTimersCount() == 1);

    // The stale bound asks for one scan. It finds nothing due and
    // rebuilds the bound to accB's deadline.
    assert(e.tbl.tickTimers(75020, r[], txLen) == 0);

    // accB still fires at its own deadline.
    assert(e.tbl.tickTimers(75021, r[], txLen) == 1 && txLen == 54);
    assert(e.tbl.tickTimers(75021, r[], txLen) == 0); // same-stamp drain

    // The probe re-armed accB. After the drain rebuild, the later
    // deadline skips and still fires on time.
    assert(e.tbl.tickTimers(150020, r[], txLen) == 0);
    assert(e.tbl.tickTimers(150021, r[], txLen) == 1);
    assert(e.tbl.timersOf(accB, tb) && tb.keepProbes == 2);
}

@("Timer cache: TIME_WAIT sweep uses the head expireMs")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int srv = listenSrv(e);
    uint iss;
    int acc = wireEstablish(e, srv, 10, iss, 30000);
    ubyte[1514] f, r;
    size_t txLen;

    // Close into TIME_WAIT: the entry lands at 35 + 2MSL = 60035.
    assert(e.tbl.close(acc, 30, f[], txLen) == SocketError.ok);
    size_t n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30000,
            80, 1001, iss + 2, TCP_FIN | TCP_ACK, 4096, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 35, r[]) > 0);
    assert(e.tbl.timeWaitCount() == 1);
    assert(e.tbl.activeTimersCount() == 0);

    // No armed timers: the sweep gate alone decides. Before the head
    // deadline the entry stays; at it, the sweep runs.
    assert(e.tbl.tickTimers(40, r[], txLen) == 0);
    assert(e.tbl.timeWaitCount() == 1);
    assert(e.tbl.tickTimers(60034, r[], txLen) == 0);
    assert(e.tbl.timeWaitCount() == 1);
    assert(e.tbl.tickTimers(60035, r[], txLen) == 0);
    assert(e.tbl.timeWaitCount() == 0);
}

// Dirty-FD readiness masks (ticket 583967efd0)

@("Dirty-FD masks: marks, drain, and reuse generations")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int srv = listenSrv(e);
    ubyte[1514] f, r;
    ubyte[64] buf;
    size_t txLen, got;

    // A completed handshake dirties the child and the listener.
    uint iss;
    int acc = wireEstablish(e, srv, 10, iss, 30000);
    assert(e.tbl.hasPendingEvent(acc) && e.tbl.hasPendingEvent(srv));
    assert(e.tbl.anyWakeEvents());

    // The wake mask carries the child too; the shard-side drain
    // consumes every bit.
    bool sawAcc = false;
    size_t wc = 0;
    while (true)
    {
        immutable int i = e.tbl.nextWakeEvent(wc);
        if (i < 0)
            break;
        sawAcc |= e.tbl.descriptorBase() + i == acc;
        e.tbl.clearWakeEvent(i);
    }
    assert(sawAcc && !e.tbl.anyWakeEvents());

    // One data segment re-dirties the child. Draining the ring and
    // taking the event leaves the app mask empty.
    size_t n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30000,
            80, 1001, iss + 1, TCP_ACK | TCP_PSH, 4096, cast(const(ubyte)[]) "X", f[]);
    e.tbl.ingest(f[0 .. n], 40, r[]);
    assert(e.tbl.hasPendingEvent(acc));
    assert(e.tbl.recv(acc, buf[], got) == SocketError.ok && got == 1);
    assert(e.tbl.takePendingEvent(acc));
    assert(e.tbl.takePendingEvent(srv));
    size_t pc = cast(size_t) e.tbl.descriptorBase();
    assert(e.tbl.nextPendingEvent(pc) == -1);

    // Closing dirties the closed fd: the wake pass must still see the
    // ready() transition to zero.
    assert(e.tbl.close(acc, 50, f[], txLen) == SocketError.ok);
    assert(e.tbl.hasPendingEvent(acc) && e.tbl.anyWakeEvents());

    // Index reuse reports a newer generation than any snapshot
    // taken before the reuse. The never-connected socket lands on a
    // fresh index (gen 1), closes it, and the next socket reuses it
    // (gen 2).
    int c1 = e.tbl.socket(SocketType.stream);
    assert(e.tbl.hasPendingEvent(c1));
    immutable uint gen1 = e.tbl.fdGenOf(c1 - e.tbl.descriptorBase());
    assert(gen1 == 1);
    assert(e.tbl.close(c1, 60, f[], txLen) == SocketError.ok);
    assert(e.tbl.hasPendingEvent(c1));
    int c2 = e.tbl.socket(SocketType.stream);
    assert(c2 == c1 && e.tbl.fdGenOf(c1 - e.tbl.descriptorBase()) == 2);
}

// ---------------------------------------------------------------------------
// GSO/TSO4 staging-buffer size and clamp (ticket 322fc89639)
// ---------------------------------------------------------------------------

/// Captures the last frame the POSIX bridge pushed to the netdev.
private ubyte[3072] bridgeSinkBuf;
private size_t bridgeSinkLen;

private int bridgeSinkFlush(const(ubyte)* d, size_t l) @trusted @nogc nothrow
{
    if (l <= bridgeSinkBuf.length)
    {
        bridgeSinkBuf[0 .. l] = d[0 .. l];
        bridgeSinkLen = l;
    }
    else
        bridgeSinkLen = 0;
    return 1;
}

@("bridge GSO: bridgeSendTo flushes a >1994-byte TSO4 response as one GSO frame")
@trusted unittest
{
    // Ticket 322fc89639: the 2048-byte shard scratch rejected the
    // 2-MSS GSO frame. The ring stalled with no timer armed. The
    // scratch is 3072 now, so the full frame reaches the sink.
    // Ticket b6e694596f: the merge rides a sink only when the sink
    // declared GSO acceptance; this sink takes frames up to the full
    // scratch, so it declares the capability.
    static ShimEnv e;
    assert(e.setup(true, true)); // ARP resolved, TSO4 negotiated
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);

    resetPosixBridge();
    assert(bindThreadToPosixShard(-1)); // no stale shard affinity
    registerPosixTable(&e.tbl, &bridgeSinkFlush, true);
    bridgeSinkLen = 0;

    ubyte[2000] body;
    body[] = 'g';
    immutable long sent = bridgeSendTo(cli, null, 0, body.ptr, body.length, 1100);
    assert(sent == 2000);
    assert(bridgeSinkLen == 54 + 2000); // one GSO frame, not a stall
    assert(bridgeSinkBuf[12 .. 14] == cast(const(ubyte)[])[0x08, 0x00]);
    uint seq, ack;
    ubyte flags;
    tcpOf(bridgeSinkBuf[0 .. bridgeSinkLen], seq, ack, flags);
    assert(seq == iss + 1 && ack == 40001);
    assert(flags == cast(ubyte)(TCP_PSH | TCP_ACK));
    immutable mark = e.tbl.takeTxOffload();
    assert(mark.gsoTcp4 && mark.gsoSize == POSIX_TCP_MSS);

    // The ring drained: nothing is left queued behind the frame.
    uint iss2, sndUna, sndNxt, rcvNxt;
    assert(e.tbl.seqOf(cli, iss2, sndUna, sndNxt, rcvNxt));
    assert(sndNxt == iss + 2001);

    resetPosixBridge();
}

@("GSO clamp: merge stays inside a short staging buffer and keeps flushing")
unittest
{
    // Ticket 322fc89639: gsoCap is clamped to the buffer minus the
    // headers. A 2048-byte buffer takes a 1994-byte merged payload;
    // the rest flushes after the peer acknowledges.
    static ShimEnv e;
    assert(e.setup(true, true));
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    immutable ushort cliPort = e.tbl.localPortOf(cli);

    ubyte[2000] body;
    body[] = 'h';
    ubyte[2048] txBuf;
    size_t wrote, txLen;
    assert(e.tbl.send(cli, body[], 1100, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 2000 && txLen == 2048);
    immutable mark = e.tbl.takeTxOffload();
    assert(mark.gsoTcp4 && mark.gsoSize == POSIX_TCP_MSS);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1 && ack == 40001);
    assert(flags == TCP_ACK); // the tail stays queued: no PSH yet

    // The peer answers for the clamped frame: the 6-byte tail
    // flushes as one plain segment on the ACK.
    ubyte[1514] reply;
    assert(ingestAckTo(e, cliPort, 40001, iss + 1995, 16384, 1200, reply[]) == 54 + 6);
    tcpOf(reply[], seq, ack, flags);
    assert(seq == iss + 1995);
    assert(flags == cast(ubyte)(TCP_PSH | TCP_ACK));
    assert(reply[54 .. 60] == body[1994 .. 2000]);
}

// ---------------------------------------------------------------------------
// Full-path inbound handling before the piggyback flush (ticket 9149813262)
// ---------------------------------------------------------------------------

@("Full-path FIN+ACK with queued TX bytes: the FIN applies and rcv_nxt moves")
unittest
{
    // Ticket 9149813262: the window-reopen flush used to return
    // before the inbound handling ran. The FIN was dropped and the
    // slot never opened CLOSE_WAIT.
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 0, iss); // peer window closed
    ubyte[1514] txBuf;
    ubyte[100] body;
    body[] = 'f';
    size_t wrote, txLen;
    assert(e.tbl.send(cli, body[], 1100, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 100 && txLen == 0); // queued only

    // A FIN,ACK opens the window again. The input must fully apply:
    // CLOSE_WAIT, rcv_nxt past the FIN octet, and EOF at read.
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, e.tbl.localPortOf(cli), 40001, iss + 1, TCP_FIN | TCP_ACK, 8192, null, frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 1200, txBuf[]) > 0);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSE_WAIT);
    uint iss2, sndUna, sndNxt, rcvNxt;
    assert(e.tbl.seqOf(cli, iss2, sndUna, sndNxt, rcvNxt));
    assert(rcvNxt == 40002);
    ubyte[8] buf;
    size_t n;
    assert(e.tbl.recv(cli, buf[], n) == SocketError.ok && n == 0); // EOF

    // The answer is the ACK with the post-FIN rcv_nxt. The queued
    // run stays for the close() drain.
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1 && ack == 40002);
    assert(flags == TCP_ACK);
}

@("Full-path DATA+FIN with queued TX bytes: payload lands, rcv_nxt counts the FIN")
unittest
{
    // Ticket 9149813262 defect 2: the DATA+FIN flush path skipped
    // reassembly, and the finReassembled bump ran only for
    // data.length == 0. rcv_nxt stayed one short.
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 0, iss);
    ubyte[1514] txBuf;
    ubyte[100] body;
    body[] = 'e';
    size_t wrote, txLen;
    assert(e.tbl.send(cli, body[], 1100, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 100 && txLen == 0);

    ubyte[20] part;
    part[] = 'x';
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, e.tbl.localPortOf(cli), 40001, iss + 1,
            TCP_FIN | TCP_PSH | TCP_ACK, 8192, part[], frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 1200, txBuf[]) > 0);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSE_WAIT);
    uint iss2, sndUna, sndNxt, rcvNxt;
    assert(e.tbl.seqOf(cli, iss2, sndUna, sndNxt, rcvNxt));
    assert(rcvNxt == 40022); // 20 payload bytes plus the FIN octet
    ubyte[32] buf;
    size_t n;
    assert(e.tbl.recv(cli, buf[], n) == SocketError.ok && n == 20);
    assert(buf[0 .. 20] == part[]);
    assert(e.tbl.recv(cli, buf[], n) == SocketError.ok && n == 0); // EOF

    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1 && ack == 40022);
    assert(flags == TCP_ACK);
}

// ---------------------------------------------------------------------------
// FIN retransmit and bounded finPending pumps (ticket cf59875abd)
// ---------------------------------------------------------------------------

@("TCP: close arms the RTO clock and a dropped FIN retransmits")
unittest
{
    // Ticket cf59875abd: the immediate close path sent the FIN with
    // no retransmit clock. One lost FIN leaked the slot forever.
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    immutable ushort cliPort = e.tbl.localPortOf(cli); // the fd dies at close
    ubyte[1514] txBuf;
    size_t txLen;

    // close() emits the FIN and arms tt_rexmt on the RTO base.
    assert(e.tbl.close(cli, 1100, txBuf[], txLen) == SocketError.ok);
    assert(txLen == 54);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1 && ack == 40001);
    assert(flags == cast(ubyte)(TCP_FIN | TCP_ACK));

    // The FIN vanishes. The RTO base deadline re-emits it; before
    // the fix the slot stayed silent forever (ticket cf59875abd).
    // The unmeasured base is the RFC 6298 1 s clamp (tickets
    // 74978079ca and 8da92f8137).
    assert(e.tbl.tickTimers(2099, txBuf[], txLen) == 0 && txLen == 0);
    assert(e.tbl.tickTimers(2100, txBuf[], txLen) == 1);
    assert(txLen == 54);
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1 && ack == 40001);
    assert(flags == cast(ubyte)(TCP_FIN | TCP_ACK));

    // The clock backs off: the next fire sits at 2100 + 1000 * 2.
    assert(e.tbl.tickTimers(4099, txBuf[], txLen) == 0 && txLen == 0);
    assert(e.tbl.tickTimers(4100, txBuf[], txLen) == 1);
    assert(txLen == 54);
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == cast(ubyte)(TCP_FIN | TCP_ACK));

    // The peer finally acknowledges the FIN: the clock stops.
    ubyte[1514] reply;
    ingestAckTo(e, cliPort, 40001, iss + 2, 16384, 16200, reply[]);
    assert(e.tbl.tickTimers(28100, txBuf[], txLen) == 0 && txLen == 0);
}

@("TCP: finPending zero-window pump is bounded")
unittest
{
    // Ticket cf59875abd: finPending with a closed window re-armed the
    // persist timer forever. The pump now has a probe budget.
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 0, iss); // the peer window stays closed
    ubyte[1514] txBuf;
    ubyte[300] body;
    body[] = 'p';
    size_t wrote, txLen;
    assert(e.tbl.send(cli, body[], 1100, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 300 && txLen == 0);

    // The deferred close arms the 100 ms pump (ticket 2b0ac86a6b).
    assert(e.tbl.close(cli, 1200, txBuf[], txLen) == SocketError.ok);
    assert(txLen == 0);

    ulong ms = 1300;
    foreach (i; 0 .. POSIX_FIN_PUMP_PROBES_MAX)
    {
        assert(e.tbl.tickTimers(ms, txBuf[], txLen) == 1 && txLen == 54);
        uint seq, ack;
        ubyte flags;
        tcpOf(txBuf[], seq, ack, flags);
        assert(flags == TCP_ACK && seq == iss + 1);
        ms += 100;
    }

    // One more firing passes the cap: the connection dies with a
    // latched timeout and the slot releases. No endless pumping.
    assert(e.tbl.tickTimers(ms, txBuf[], txLen) == 1);
    assert(txLen == 0);
    assert(!e.tbl.isOpen(cli));
}

// ---------------------------------------------------------------------------
// ARP request emission and the short TX retry clock (ticket b2f72f1c7e)
// ---------------------------------------------------------------------------

@("TX with unresolved ARP emits the ARP request and retries after resolve")
unittest
{
    // Ticket b2f72f1c7e: flushSegment dropped the ARP request frame
    // and left the queued bytes with no timer at all.
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);

    // Drop the ARP entry while the connection lives. The send runs
    // past the request retry window, so the request goes out.
    e.stack.arp.markIncomplete(e.localIp, 1200);
    ubyte[100] body;
    body[] = 'a';
    ubyte[1514] txBuf;
    size_t wrote, txLen;
    assert(e.tbl.send(cli, body[], 2200, txBuf[], wrote, txLen) == SocketError.ok);
    // Old code: txLen 0, the request discarded, no timer armed.
    assert(wrote == 100 && txLen == 42);
    assert(txBuf[12 .. 14] == cast(const(ubyte)[])[0x08, 0x06]);
    ShimTimers t;
    assert(e.tbl.timersOf(cli, t) && t.persistArmed);
    assert(t.persistDeadline == 2200 + POSIX_TX_RETRY_MS);

    // ARP resolves; the retry tick flushes the queued response.
    reseed(e, 2500);
    assert(e.tbl.tickTimers(3200, txBuf[], txLen) == 1);
    assert(txLen == 54 + 100);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(seq == iss + 1 && ack == 40001);
    assert(flags == cast(ubyte)(TCP_PSH | TCP_ACK));
    assert(txBuf[54 .. 154] == body[]);
}

// ---------------------------------------------------------------------------
// Out-of-window seq/ack cannot poison sndWl1/sndWl2 (ticket 356480eee1)
// ---------------------------------------------------------------------------

@("out-of-window seq or future ack with zero window cannot wedge sndWnd")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);

    ubyte[1514] txBuf;
    size_t wrote, txLen;

    // 1) Out-of-window sequence number (far past rcvNxt + rcvWnd) with window 0.
    ingestAck(e, cli, 40001 + 100_000, iss + 1, 0, 1100);

    // 2) Future acknowledgement (past sndNxt) with window 0.
    ingestAck(e, cli, 40001, iss + 500, 0, 1110);

    // Send window must remain open: a normal send flushes immediately.
    ubyte[64] payload;
    payload[] = 'x';
    assert(e.tbl.send(cli, payload[], 1120, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 64 && txLen == 54 + 64);
}

// ---------------------------------------------------------------------------
// Ticket a7a4d73b85: finPending open-window cap, setOsSockHandle wake,
// and shardTxHold capacity/reset
// ---------------------------------------------------------------------------

@("finPending with open window and unresolved ARP stops after probe cap")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);

    e.stack.arp.markIncomplete(e.localIp, 1200);
    ubyte[64] body;
    body[] = 'z';
    ubyte[1514] txBuf;
    size_t wrote, txLen;
    assert(e.tbl.send(cli, body[], 2200, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 64);
    assert(e.tbl.close(cli, 2210, txBuf[], txLen) == SocketError.ok);

    ulong ms = 2200 + POSIX_TX_RETRY_MS;
    foreach (i; 0 .. POSIX_FIN_PUMP_PROBES_MAX)
    {
        assert(e.tbl.tickTimers(ms, txBuf[], txLen) == 1);
        assert(e.tbl.activeRingsCount() == 1);
        ms += POSIX_FIN_PUMP_MS;
    }
    assert(e.tbl.tickTimers(ms, txBuf[], txLen) == 1);
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.tickTimers(ms + POSIX_FIN_PUMP_MS, txBuf[], txLen) == 0);
}

@("setOsSockHandle marks wake event when attaching a handle")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    e.tbl.clearWakeEvent(cli);
    assert(!e.tbl.anyWakeEvents());

    int dummy;
    assert(() @trusted { return e.tbl.setOsSockHandle(cli, &dummy); }());
    assert(e.tbl.anyWakeEvents());
}

// Ticket 74793f76bf: advertise receive space after the application drains it.
private void fillReceiveRing(ref ShimEnv e, int cli, uint iss)
{
    ubyte[1024] payload;
    ubyte[1514] frame, reply;
    payload[] = 'p';
    foreach (i; 0 .. 2)
    {
        size_t len = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
                8099, e.tbl.localPortOf(cli), 40001 + i * 1024, iss + 1,
                TCP_PSH | TCP_ACK, 16384, payload[], frame[]);
        size_t sent = e.tbl.ingest(frame[0 .. len], 2000 + i, reply[]);
        if (i == 0)
            assert(sent == 0);
        else
        {
            assert(sent == 54);
            assert(reply[48] == 0 && reply[49] == 0);
        }
    }
}

@("TCP: drained receive space schedules one window update")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    fillReceiveRing(e, cli, iss);
    ubyte[2048] buf;
    ubyte[1514] frame;
    size_t n, len;
    ShimTimers timers;

    assert(e.tbl.recv(cli, buf[0 .. 100], n) == SocketError.ok && n == 100);
    assert(e.tbl.tickTimers(2100, frame[], len) == 0 && len == 0);
    assert(e.tbl.timersOf(cli, timers) && !timers.delackArmed);
    assert(e.tbl.recv(cli, buf[0 .. 1360], n) == SocketError.ok && n == 1360);
    assert(e.tbl.tickTimers(2101, frame[], len) == 0 && len == 0);
    assert(e.tbl.timersOf(cli, timers) && timers.delackArmed && timers.delackDeadline == 2301);
    assert(e.tbl.tickTimers(2300, frame[], len) == 0);
    assert(e.tbl.tickTimers(2301, frame[], len) == 1 && len == 54);
    uint seq, ack;
    ubyte flags;
    tcpOf(frame[], seq, ack, flags);
    assert(flags == TCP_ACK && ack == 40001 + 2048);
    assert((cast(uint) frame[48] << 8 | frame[49]) == 1460);
    assert(e.tbl.tickTimers(2301, frame[], len) == 0 && len == 0);
}

@("TCP: a fully drained ring updates a small window and piggybacks")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ubyte[1514] frame, reply;
    ubyte[8] buf;
    size_t n, len, wrote;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, e.tbl.localPortOf(cli), 40001, iss + 1, TCP_PSH | TCP_ACK,
            16384, cast(const(ubyte)[]) "ABCD", frame[]);
    assert(e.tbl.ingest(frame[0 .. flen], 2000, reply[]) == 0);
    assert(e.tbl.tickTimers(2200, reply[], len) == 1 && len == 54);
    assert((cast(uint) reply[48] << 8 | reply[49]) == 2044);
    assert(e.tbl.recv(cli, buf[], n) == SocketError.ok && n == 4);
    assert(e.tbl.tickTimers(2201, reply[], len) == 0);
    ShimTimers timers;
    assert(e.tbl.timersOf(cli, timers) && timers.delackDeadline == 2401);
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "X", 2202, reply[], wrote, len) == SocketError.ok);
    assert(wrote == 1 && len == 55);
    assert((cast(uint) reply[48] << 8 | reply[49]) == 2048);
    assert(e.tbl.tickTimers(2401, reply[], len) == 0 && len == 0);
}

@("TCP: a frame before the pump cancels the drained window update")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    fillReceiveRing(e, cli, iss);
    ubyte[2048] buf;
    ubyte[1514] frame;
    size_t n, len, wrote;
    assert(e.tbl.recv(cli, buf[], n) == SocketError.ok && n == 2048);
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "X", 2100, frame[], wrote, len) == SocketError.ok);
    assert(wrote == 1 && len == 55);
    assert((cast(uint) frame[48] << 8 | frame[49]) == 2048);
    assert(e.tbl.tickTimers(2101, frame[], len) == 0 && len == 0);
    ShimTimers timers;
    assert(e.tbl.timersOf(cli, timers) && !timers.delackArmed);
}

@("TCP: a window update retries after unresolved ARP")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    fillReceiveRing(e, cli, iss);
    ubyte[2048] buf;
    ubyte[1514] frame;
    size_t n, len;
    assert(e.tbl.recv(cli, buf[], n) == SocketError.ok && n == 2048);
    assert(e.tbl.tickTimers(2100, frame[], len) == 0);
    e.stack.arp.markIncomplete(e.localIp, 2101);
    assert(e.tbl.tickTimers(2300, frame[], len) == 1);
    ShimTimers timers;
    assert(e.tbl.timersOf(cli, timers) && timers.delackArmed && timers.delackDeadline == 2500);
    reseed(e, 2400);
    assert(e.tbl.tickTimers(2500, frame[], len) == 1 && len == 54);
    assert(frame[47] == TCP_ACK && (cast(uint) frame[48] << 8 | frame[49]) == 2048);
    assert(e.tbl.tickTimers(2500, frame[], len) == 0);
}

@("TCP: a 100 request pipeline resumes after each full receive ring")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ubyte[64] request;
    ubyte[2048] buf;
    ubyte[1514] frame, reply;
    request[] = 'q';
    size_t read, len;
    uint peerSeq = 40001;
    ulong nowMs = 2000;
    foreach (i; 0 .. 100)
    {
        size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp,
                e.localIp, 8099, e.tbl.localPortOf(cli), peerSeq, iss + 1,
                TCP_PSH | TCP_ACK, 16384, request[], frame[]);
        len = e.tbl.ingest(frame[0 .. flen], nowMs, reply[]);
        peerSeq += 64;
        if ((i + 1) % 32 == 0)
        {
            assert(len == 54 && reply[48] == 0 && reply[49] == 0);
            assert(e.tbl.recv(cli, buf[], read) == SocketError.ok && read == 2048);
            assert(e.tbl.tickTimers(nowMs, reply[], len) == 0);
            nowMs += 200;
            assert(e.tbl.tickTimers(nowMs, reply[], len) == 1 && len == 54);
            assert(reply[47] == TCP_ACK && (cast(uint) reply[48] << 8 | reply[49]) == 2048);
        }
        nowMs += 1;
    }
    assert(e.tbl.recv(cli, buf[], read) == SocketError.ok && read == 4 * 64);
    assert(peerSeq == 40001 + 100 * 64);
}

// Ticket 9a59b24d1e: RTO exhaustion and close output.

@("TCP: SYN-RECEIVED RTO drops at shift three with RST")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.connect(cli, e.localIp, 8099, 1000, txBuf[], txLen) == SocketError.wouldBlock);
    uint iss, sndUna, sndNxt, rcvNxt;
    assert(e.tbl.seqOf(cli, iss, sndUna, sndNxt, rcvNxt));

    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, e.tbl.localPortOf(cli), 31000, 0, TCP_SYN, 16384, null, frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 1005, txBuf[]) > 0);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.SYN_RECEIVED);
    assert(e.tbl.seqOf(cli, iss, sndUna, sndNxt, rcvNxt));
    immutable uint closeSeq = sndNxt;
    immutable uint closeAck = rcvNxt;

    // Shifts 0, 1, and 2 retransmit SYN,ACK. Shift 3 is the
    // TCP_SYNACKMAXRXTSHIFT exhaustion boundary.
    enum ulong[3] fires = [2000, 4000, 8000];
    foreach (i, ms; fires)
    {
        assert(e.tbl.tickTimers(ms, txBuf[], txLen) == 1 && txLen == 58);
        ShimTimers t;
        assert(e.tbl.timersOf(cli, t) && t.rexmtArmed);
        assert(t.rexmtShift == cast(ubyte)(i + 1));
        assert(t.rexmtMode == RexmtMode.Rexmt);
    }

    assert(e.tbl.tickTimers(16000, txBuf[], txLen) == 1 && txLen == 54);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK));
    assert(seq == closeSeq && ack == closeAck);
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSED);
    assert(e.tbl.softError(cli) == SocketError.timeout);
    assert(e.tbl.activeTimersCount() == 0);
}

@("TCP: established RTO exhaustion emits RST only after sink acceptance")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ubyte[1514] txBuf;
    size_t wrote, txLen;
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "hello", 2000, txBuf[], wrote,
            txLen) == SocketError.ok);
    assert(wrote == 5 && txLen == 59);
    uint sndUna, sndNxt, rcvNxt;
    assert(e.tbl.seqOf(cli, iss, sndUna, sndNxt, rcvNxt));
    immutable uint closeSeq = sndNxt;
    immutable uint closeAck = rcvNxt;

    // Shift 11 retransmits. Shift 12 is the ordinary RTO drop boundary.
    enum ulong[12] fires = [
            3000, 5000, 9000, 17000, 33000, 65000, 129000, 193000, 257000, 321000,
            385000, 449000
        ];
    foreach (i, ms; fires)
    {
        if (ms == 321000)
            reseed(e, 310000);
        assert(e.tbl.tickTimers(ms, txBuf[], txLen) == 1 && txLen == 59);
        ShimTimers t;
        assert(e.tbl.timersOf(cli, t) && t.rexmtArmed);
        assert(t.rexmtShift == cast(ubyte)(i + 1));
    }

    // A refused close RST stays pending. It must not release the slot
    // or let the expired RTO retransmit the payload instead.
    afterCloseSinkBusy = true;
    afterCloseSinkCalls = 0;
    e.tbl.setEmitSink(&afterCloseSink);
    assert(e.tbl.tickTimers(513000, txBuf[], txLen) == 1 && txLen == 0);
    assert(afterCloseSinkCalls == 1);
    assert(afterCloseSinkLastFlags == (TCP_RST | TCP_ACK));
    assert(afterCloseSinkLastSeq == closeSeq && afterCloseSinkLastAck == closeAck);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.ESTABLISHED);
    assert(e.tbl.activeRingsCount() == 1);
    ShimTimers t;
    assert(e.tbl.timersOf(cli, t) && !t.rexmtArmed && t.persistArmed);

    // The expired keep-alive timer cannot overtake the pending RST.
    assert(e.tbl.tickTimers(513000, txBuf[], txLen) == 0 && txLen == 0);
    assert(afterCloseSinkCalls == 1);

    afterCloseSinkBusy = false;
    assert(e.tbl.tickTimers(513001, txBuf[], txLen) == 1 && txLen == 0);
    assert(afterCloseSinkCalls == 2);
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSED);
    assert(e.tbl.softError(cli) == SocketError.timeout);
    assert(e.tbl.activeTimersCount() == 0);
    // A non-appClosed timeout keeps the ring allocation until close(2).
    assert(e.tbl.activeRingsCount() == 1);
    ubyte[8] buf;
    size_t n;
    assert(e.tbl.recv(cli, buf[], n) == SocketError.timeout);
    assert(e.tbl.close(cli, 513002, txBuf[], txLen) == SocketError.ok);
    assert(e.tbl.activeRingsCount() == 0);
    e.tbl.setEmitSink(null);
}

@("TCP: CLOSE_WAIT RTO expiry does not use the retransmission fallback")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ubyte[1514] txBuf;
    size_t wrote, txLen;
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "hello", 2000, txBuf[], wrote,
            txLen) == SocketError.ok);
    assert(wrote == 5 && txLen == 59);

    // The old ACK leaves the data unacknowledged. The FIN moves to
    // CLOSE_WAIT while the RTO remains armed.
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, e.tbl.localPortOf(cli), 40001, iss + 1, TCP_FIN | TCP_ACK, 16384, null, frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 2500, txBuf[]) > 0);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSE_WAIT);
    ShimTimers t;
    assert(e.tbl.timersOf(cli, t) && t.rexmtArmed);

    // timer_tt_rexmt_1 excludes CLOSE_WAIT. Clear the expired RTO
    // without retransmitting, re-arming, or emitting a close RST.
    assert(e.tbl.tickTimers(3000, txBuf[], txLen) == 1 && txLen == 0);
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSE_WAIT);
    assert(e.tbl.timersOf(cli, t) && !t.rexmtArmed);
    assert(e.tbl.tickTimers(3000, txBuf[], txLen) == 0 && txLen == 0);
}

// Ticket 431ad471a1: model timer priority and explicit POSIX policy.

@("TCP: delayed ACK precedes keep-alive when both are due")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);

    // The peer data arms delayed ACK for 1210 ms. Keep-alive is due at
    // 76010 ms. Jump directly to that deadline so both timers are due.
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, e.tbl.localPortOf(cli), 40001, iss + 1, TCP_PSH | TCP_ACK,
            16384, cast(const(ubyte)[]) "x", frame[]);
    assert(flen > 0);
    ubyte[1514] txBuf;
    assert(e.tbl.ingest(frame[0 .. flen], 1010, txBuf[]) == 0);
    ShimTimers t;
    assert(e.tbl.timersOf(cli, t));
    assert(t.pendingAck && t.delackArmed && t.delackDeadline == 1210);
    assert(t.keepArmed && t.keepDeadline == 76010);
    size_t txLen;

    // The model order emits delayed ACK first. The same-stamp drain
    // then emits the keep-alive probe as a separate firing.
    assert(e.tbl.tickTimers(76010, txBuf[], txLen) == 1 && txLen == 54);
    assert(e.tbl.timersOf(cli, t));
    assert(!t.pendingAck && !t.delackArmed && t.keepProbes == 0);
    assert(e.tbl.tickTimers(76010, txBuf[], txLen) == 1 && txLen == 54);
    assert(e.tbl.timersOf(cli, t) && t.keepProbes == 1);
}

// Ticket f1de53ef57: send rules and explicit POSIX error policy.

@("TCP: CLOSE_WAIT accepts send without changing state")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);

    ubyte[1514] frame;
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, e.tbl.localPortOf(cli), 40001, iss + 1, TCP_FIN | TCP_ACK, 16384, null, frame[]);
    assert(flen > 0);
    ubyte[1514] txBuf;
    assert(e.tbl.ingest(frame[0 .. flen], 1100, txBuf[]) > 0);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSE_WAIT);

    size_t wrote, txLen;
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "world", 1200, txBuf[], wrote,
            txLen) == SocketError.ok);
    assert(wrote == 5 && txLen == 59);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == (TCP_PSH | TCP_ACK));
    assert(seq == iss + 1 && ack == 40002);
    assert(txBuf[54 .. 59] == cast(const(ubyte)[]) "world");
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSE_WAIT);
}

@("UDP: oversize send reports messageTooBig after implicit bind")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int u = e.tbl.socket(SocketType.dgram);
    ubyte[UDP_MAX_DATAGRAM + 1] data;
    data[] = 0x5a;
    ubyte[1514] txBuf;
    size_t wrote, txLen;
    assert(e.tbl.send(u, data[], 0, txBuf[], wrote, txLen) == SocketError.messageTooBig);
    assert(wrote == 0 && txLen == 0);

    ubyte[4] ip;
    ushort port;
    assert(e.tbl.localOf(u, ip, port) && port != 0);
    assert(errnoOf(SocketError.messageTooBig) == E_MSGSIZE);
    assert(errOf(SocketError.messageTooBig) == -E_MSGSIZE);
}

@("TCP: send keeps sticky SO_ERROR after refusal")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    size_t txLen;
    int cli = e.tbl.socket(SocketType.stream);
    assert(e.tbl.connect(cli, e.localIp, 9999, 50, txBuf[], txLen) == SocketError.wouldBlock);
    feed(e.tbl, txBuf[0 .. txLen], 51, 3);
    assert(e.tbl.softError(cli) == SocketError.connRefused);

    ubyte[4] data;
    size_t wrote;
    assert(e.tbl.send(cli, data[], 60, txBuf[], wrote, txLen) == SocketError.connRefused);
    assert(wrote == 0 && txLen == 0);
    assert(e.tbl.softError(cli) == SocketError.connRefused);
    assert((e.tbl.ready(cli) & READY_ERROR) != 0);
    assert(e.tbl.send(cli, data[], 61, txBuf[], wrote, txLen) == SocketError.connRefused);
    assert(e.tbl.softError(cli) == SocketError.connRefused);
}

// Ticket 411f54d36b: output and close coverage.

@("TCP: SYN-RECEIVED close emits RST and releases the slot")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    int srv = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 1) == SocketError.ok);
    int cli = e.tbl.socket(SocketType.stream);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.connect(cli, e.localIp, 80, 100, txBuf[], txLen) == SocketError.wouldBlock);
    feed(e.tbl, txBuf[0 .. txLen], 101, 1);
    assert(e.tbl.backlogWaiting(srv) == 1);

    int acc;
    ubyte[4] peer;
    ushort peerPort;
    assert(e.tbl.accept(srv, acc, peer, peerPort) == SocketError.ok);
    TcpState st;
    assert(e.tbl.stateOf(acc, st) && st == TcpState.SYN_RECEIVED);
    assert(e.tbl.close(acc, 110, txBuf[], txLen) == SocketError.ok);
    assert(txLen == 54);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == TCP_RST);
    assert(!e.tbl.isOpen(acc));
}

@("TCP: listener close releases queued children")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    int srv = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 2) == SocketError.ok);
    int[2] clients;
    uint[2] clientSndNxt;
    uint[2] clientRcvNxt;
    enum ulong[2] starts = [200, 210];
    foreach (i, t0; starts)
    {
        clients[i] = e.tbl.socket(SocketType.stream);
        ubyte[1514] txBuf;
        size_t txLen;
        assert(e.tbl.connect(clients[i], e.localIp, 80, t0, txBuf[],
                txLen) == SocketError.wouldBlock);
        feed(e.tbl, txBuf[0 .. txLen], t0, 4);
        TcpState st;
        assert(e.tbl.stateOf(clients[i], st) && st == TcpState.ESTABLISHED);
        uint iss, sndUna, sndNxt, rcvNxt;
        assert(e.tbl.seqOf(clients[i], iss, sndUna, sndNxt, rcvNxt));
        clientSndNxt[i] = sndNxt;
        clientRcvNxt[i] = rcvNxt;
    }
    int cli1 = clients[0];
    int cli2 = clients[1];
    assert(e.tbl.backlogWaiting(srv) == 2);
    assert(e.tbl.activeRingsCount() == 4);

    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.close(srv, 300, txBuf[], txLen) == SocketError.ok);
    assert(!e.tbl.isOpen(srv));
    assert(e.tbl.isOpen(cli1) && e.tbl.isOpen(cli2));
    assert(txLen == 54);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK));
    assert(seq == clientRcvNxt[0] && ack == clientSndNxt[0]);
    // The second child remains pending until the timer pump drains it.
    assert(e.tbl.activeRingsCount() == 3);
    assert(e.tbl.activeTimersCount() == 3);
    immutable size_t fired = e.tbl.tickTimers(301, txBuf[], txLen);
    assert(fired == 1);
    assert(txLen == 54);
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK));
    assert(seq == clientRcvNxt[1] && ack == clientSndNxt[1]);
    assert(e.tbl.activeRingsCount() == 2);
    assert(e.tbl.tickTimers(301, txBuf[], txLen) == 0 && txLen == 0);
}

@("TCP: listener close retries refused child RSTs exactly once")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    int srv = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 2) == SocketError.ok);
    int[2] clients;
    uint[2] clientSndNxt;
    uint[2] clientRcvNxt;
    enum ulong[2] starts = [400, 410];
    foreach (i, t0; starts)
    {
        clients[i] = e.tbl.socket(SocketType.stream);
        ubyte[1514] txBuf;
        size_t txLen;
        assert(e.tbl.connect(clients[i], e.localIp, 80, t0, txBuf[],
                txLen) == SocketError.wouldBlock);
        feed(e.tbl, txBuf[0 .. txLen], t0, 4);
        TcpState st;
        assert(e.tbl.stateOf(clients[i], st) && st == TcpState.ESTABLISHED);
        uint iss, sndUna, sndNxt, rcvNxt;
        assert(e.tbl.seqOf(clients[i], iss, sndUna, sndNxt, rcvNxt));
        clientSndNxt[i] = sndNxt;
        clientRcvNxt[i] = rcvNxt;
    }
    assert(e.tbl.backlogWaiting(srv) == 2);
    assert(e.tbl.activeRingsCount() == 4);

    listenerSinkCalls = 0;
    listenerSinkAccepted = 0;
    listenerSinkBusy = true;
    e.tbl.setEmitSink(&listenerSink);
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.close(srv, 500, txBuf[], txLen) == SocketError.ok);
    assert(!e.tbl.isOpen(srv));
    assert(txLen == 0);
    assert(listenerSinkCalls == 1 && listenerSinkAccepted == 0);
    assert(e.tbl.activeRingsCount() == 4);

    listenerSinkBusy = false;
    assert(e.tbl.tickTimers(501, txBuf[], txLen) == 1);
    assert(e.tbl.activeRingsCount() == 3);
    assert(e.tbl.tickTimers(501, txBuf[], txLen) == 1);
    assert(e.tbl.activeRingsCount() == 2);
    assert(listenerSinkAccepted == 2 && listenerSinkCalls == 3);
    assert(listenerSinkFlags[1] == (TCP_RST | TCP_ACK));
    assert(listenerSinkFlags[2] == (TCP_RST | TCP_ACK));
    assert(listenerSinkSeq[1] == clientRcvNxt[0]);
    assert(listenerSinkAck[1] == clientSndNxt[0]);
    assert(listenerSinkSeq[2] == clientRcvNxt[1]);
    assert(listenerSinkAck[2] == clientSndNxt[1]);
    assert(e.tbl.tickTimers(501, txBuf[], txLen) == 0 && txLen == 0);
    e.tbl.setEmitSink(null);
}

@("TCP: shutdownWrite FIN_WAIT_1 peer FIN+ACK then close releases slot and rings")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    ubyte[16] rxBuf;
    size_t txLen;
    size_t rxLen;
    ubyte[4] srcIp;
    ushort srcPort;

    foreach (i; 0 .. 32)
    {
        ulong t0 = 1000 + cast(ulong) i * 100;
        int cli = e.tbl.socket(SocketType.stream);
        assert(cli >= 0);
        uint iss;
        handshakePeer(e, cli, t0, 16384, iss);
        ushort port = e.tbl.localPortOf(cli);
        assert(e.tbl.shutdownWrite(cli, t0 + 20, txBuf[], txLen) == SocketError.ok);
        assert(txLen > 0);
        size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp,
                e.localIp, 8099, port, 40001, iss + 2, TCP_FIN | TCP_ACK, 16384, null, frame[]);
        assert(flen > 0);
        assert(e.tbl.ingest(frame[0 .. flen], t0 + 30, txBuf[]) > 0);
        assert(e.tbl.isOpen(cli));
        assert(e.tbl.timeWaitCount() >= 1);
        if (i == 0)
            assert(e.tbl.timeWaitCount() == 1);
        assert(e.tbl.recvFrom(cli, rxBuf[], rxLen, srcIp, srcPort) == SocketError.ok);
        assert(rxLen == 0);
        assert(e.tbl.close(cli, t0 + 40, txBuf[], txLen) == SocketError.ok);
        assert(!e.tbl.isOpen(cli));
        assert(e.tbl.activeRingsCount() == 0);
        assert(e.tbl.activeTimersCount() == 0);
    }
}

@("TCP: shutdownWrite FIN_WAIT_2 peer FIN then close releases slot and rings")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    size_t txLen;
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    assert(e.tbl.shutdownWrite(cli, 1020, txBuf[], txLen) == SocketError.ok);
    ingestAckTo(e, port, 40001, iss + 2, 16384, 1030, txBuf[]);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.FIN_WAIT_2);
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, iss + 2, TCP_FIN | TCP_ACK, 16384, null, frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 1040, txBuf[]) > 0);
    assert(e.tbl.isOpen(cli));
    assert(e.tbl.stateOf(cli, st) && st == TcpState.TIME_WAIT);
    assert(e.tbl.timeWaitCount() == 1);
    assert(e.tbl.activeTimersCount() == 0);
    assert(e.tbl.close(cli, 1050, txBuf[], txLen) == SocketError.ok);
    assert(!e.tbl.isOpen(cli));
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
}

@("TCP: simultaneous close via shutdownWrite then close releases slot and rings")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    size_t txLen;
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    assert(e.tbl.shutdownWrite(cli, 1020, txBuf[], txLen) == SocketError.ok);
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, iss + 1, TCP_FIN | TCP_ACK, 16384, null, frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 1030, txBuf[]) > 0);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSING);
    ingestAckTo(e, port, 40002, iss + 2, 16384, 1040, txBuf[]);
    assert(e.tbl.isOpen(cli));
    assert(e.tbl.stateOf(cli, st) && st == TcpState.TIME_WAIT);
    assert(e.tbl.timeWaitCount() == 1);
    assert(e.tbl.activeTimersCount() == 0);
    assert(e.tbl.close(cli, 1050, txBuf[], txLen) == SocketError.ok);
    assert(!e.tbl.isOpen(cli));
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
}

@("TCP: passive CLOSE_WAIT shutdownWrite LAST_ACK keeps fd open until close")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    size_t txLen;
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    size_t flen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, iss + 1, TCP_FIN | TCP_ACK, 16384, null, frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 1020, txBuf[]) > 0);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSE_WAIT);
    assert(e.tbl.shutdownWrite(cli, 1030, txBuf[], txLen) == SocketError.ok);
    assert(e.tbl.stateOf(cli, st) && st == TcpState.LAST_ACK);
    ingestAckTo(e, port, 40002, iss + 2, 16384, 1040, txBuf[]);
    assert(e.tbl.isOpen(cli));
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSED);
    assert(e.tbl.activeTimersCount() == 0);
    assert(e.tbl.close(cli, 1050, txBuf[], txLen) == SocketError.ok);
    assert(!e.tbl.isOpen(cli));
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
}

@("TCP: closing old unclosed TIME_WAIT fd does not detach reused 4-tuple")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    ubyte[32] rxBuf;
    size_t txLen;
    size_t rxLen;
    ubyte[4] srcIp;
    ushort srcPort;

    int srv = e.tbl.socket(SocketType.stream);
    assert(srv >= 0);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 4) == SocketError.ok);

    // Establish first passive connection from peerIp:45000 -> localIp:80.
    size_t syn1 = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            45000, 80, 1000, 0, TCP_SYN, 16384, null, frame[]);
    assert(e.tbl.ingest(frame[0 .. syn1], 1000, txBuf[]) > 0);
    uint s1Seq, s1Ack;
    ubyte s1Flags;
    tcpOf(txBuf[], s1Seq, s1Ack, s1Flags);
    assert(s1Flags == (TCP_SYN | TCP_ACK));
    int oldFd;
    ubyte[4] pip;
    ushort pport;
    assert(e.tbl.accept(srv, oldFd, pip, pport) == SocketError.ok);
    size_t ack1 = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            45000, 80, 1001, s1Seq + 1, TCP_ACK, 16384, null, frame[]);
    e.tbl.ingest(frame[0 .. ack1], 1010, txBuf[]);

    // Half-close and receive peer FIN+ACK so oldFd enters TIME_WAIT while still open.
    assert(e.tbl.shutdownWrite(oldFd, 1020, txBuf[], txLen) == SocketError.ok);
    size_t fin1 = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            45000, 80, 1001, s1Seq + 2, TCP_FIN | TCP_ACK, 16384, null, frame[]);
    assert(e.tbl.ingest(frame[0 .. fin1], 1030, txBuf[]) > 0);
    assert(e.tbl.isOpen(oldFd));
    assert(e.tbl.timeWaitCount() == 1);

    // RFC 1122 SYN reuse on the exact same 4-tuple while oldFd is still open.
    size_t syn2 = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            45000, 80, 50000, 0, TCP_SYN, 16384, null, frame[]);
    assert(e.tbl.ingest(frame[0 .. syn2], 1040, txBuf[]) > 0);
    uint s2Seq, s2Ack;
    ubyte s2Flags;
    tcpOf(txBuf[], s2Seq, s2Ack, s2Flags);
    assert(s2Flags == (TCP_SYN | TCP_ACK));
    int newFd;
    assert(e.tbl.accept(srv, newFd, pip, pport) == SocketError.ok);
    size_t ack2 = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            45000, 80, 50001, s2Seq + 1, TCP_ACK, 16384, null, frame[]);
    e.tbl.ingest(frame[0 .. ack2], 1050, txBuf[]);

    // Close oldFd and verify newFd still receives data on the reused 4-tuple.
    assert(e.tbl.close(oldFd, 1060, txBuf[], txLen) == SocketError.ok);
    assert(!e.tbl.isOpen(oldFd));
    size_t data2 = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            45000, 80, 50001, s2Seq + 1, TCP_PSH | TCP_ACK, 16384,
            cast(const(ubyte)[]) "ok", frame[]);
    e.tbl.ingest(frame[0 .. data2], 1070, txBuf[]);
    assert(e.tbl.recvFrom(newFd, rxBuf[], rxLen, srcIp, srcPort) == SocketError.ok);
    assert(rxLen == 2 && rxBuf[0 .. 2] == "ok");
}

@("TCP: sendPendingRst stops after POSIX_RST_RETRY_MAX on unresolved ARP")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    size_t txLen;

    // 1. Data-after-close pending RST to an off-link peer with incomplete gateway ARP.
    static immutable ubyte[4] remoteIp = [198, 51, 100, 1];
    int srv0 = e.tbl.socket(SocketType.stream);
    assert(srv0 >= 0);
    assert(e.tbl.bind(srv0, e.localIp, 8081) == SocketError.ok);
    assert(e.tbl.listen(srv0, 2) == SocketError.ok);
    size_t syn0 = makeTcpFrame(e.localMac, e.localMac, remoteIp, e.localIp,
            45050, 8081, 1000, 0, TCP_SYN, 16384, null, frame[]);
    assert(e.tbl.ingest(frame[0 .. syn0], 1000, txBuf[]) > 0);
    uint s0Seq, s0Ack;
    ubyte s0Flags;
    tcpOf(txBuf[], s0Seq, s0Ack, s0Flags);
    int cli;
    ubyte[4] dummyIp;
    ushort dummyPort;
    assert(e.tbl.accept(srv0, cli, dummyIp, dummyPort) == SocketError.ok);
    size_t ack0 = makeTcpFrame(e.localMac, e.localMac, remoteIp, e.localIp,
            45050, 8081, 1001, s0Seq + 1, TCP_ACK, 16384, null, frame[]);
    e.tbl.ingest(frame[0 .. ack0], 1010, txBuf[]);
    assert(e.tbl.close(cli, 1020, txBuf[], txLen) == SocketError.ok);
    size_t finAck0 = makeTcpFrame(e.localMac, e.localMac, remoteIp, e.localIp,
            45050, 8081, 1001, s0Seq + 2, TCP_ACK, 16384, null, frame[]);
    e.tbl.ingest(frame[0 .. finAck0], 1030, txBuf[]);
    e.stack.arp.markIncomplete(e.peerIp, 1040);
    size_t dataLen = makeTcpFrame(e.localMac, e.localMac, remoteIp, e.localIp,
            45050, 8081, 1001, s0Seq + 2, TCP_PSH | TCP_ACK, 16384,
            cast(const(ubyte)[]) "x", frame[]);
    e.tbl.ingest(frame[0 .. dataLen], 1050, txBuf[]);
    assert(e.tbl.activeRingsCount() == 1);
    ulong now = 1050 + POSIX_TX_RETRY_MS;
    foreach (_; 0 .. POSIX_RST_RETRY_MAX)
    {
        assert(e.tbl.tickTimers(now, txBuf[], txLen) == 1);
        now += POSIX_TX_RETRY_MS;
    }
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
    assert(e.tbl.close(srv0, now, txBuf[], txLen) == SocketError.ok);
    e.stack.arp.update(e.peerIp, e.localMac, now);

    // 2. Listener-close pending child RST.
    e.stack.arp.update(e.localIp, e.localMac, now);
    int srv = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 2) == SocketError.ok);
    size_t synLen = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            45100, 80, 2000, 0, TCP_SYN, 16384, null, frame[]);
    assert(e.tbl.ingest(frame[0 .. synLen], now, txBuf[]) > 0);
    assert(e.tbl.activeRingsCount() == 1);
    e.stack.arp.markIncomplete(e.peerIp, now);
    assert(e.tbl.close(srv, now, txBuf[], txLen) == SocketError.ok);
    assert(e.tbl.activeRingsCount() == 1);
    now += POSIX_TX_RETRY_MS;
    foreach (_; 0 .. POSIX_RST_RETRY_MAX)
    {
        assert(e.tbl.tickTimers(now, txBuf[], txLen) == 1);
        now += POSIX_TX_RETRY_MS;
    }
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);

    // 3. RTO-exhaustion pending RST (rstTimeoutClose) on open socket.
    e.stack.arp.update(e.localIp, e.localMac, now);
    int cli2 = e.tbl.socket(SocketType.stream);
    assert(cli2 >= 0);
    uint iss2;
    handshakePeer(e, cli2, now, 16384, iss2);
    ubyte[16] payload;
    payload[] = 'a';
    size_t wrote;
    assert(e.tbl.send(cli2, payload[], now + 20, txBuf[], wrote, txLen) == SocketError.ok);
    ulong t = now + 20;
    foreach (_; 0 .. 12)
    {
        t += 64_000;
        reseed(e, t);
        assert(e.tbl.tickTimers(t, txBuf[], txLen) == 1);
    }
    e.stack.arp.markIncomplete(e.localIp, t);
    t += 64_000;
    assert(e.tbl.tickTimers(t, txBuf[], txLen) == 1);
    t += POSIX_TX_RETRY_MS;
    foreach (_; 0 .. POSIX_RST_RETRY_MAX)
    {
        assert(e.tbl.tickTimers(t, txBuf[], txLen) == 1);
        t += POSIX_TX_RETRY_MS;
    }
    TcpState st;
    assert(e.tbl.stateOf(cli2, st) && st == TcpState.CLOSED);
    assert(e.tbl.softError(cli2) == SocketError.timeout);
    assert(e.tbl.activeTimersCount() == 0);
    assert(e.tbl.close(cli2, t, txBuf[], txLen) == SocketError.ok);
    assert(e.tbl.activeRingsCount() == 0);
}

@("TCP: unclosed RST and connectTimeout detach from tcpConnMap")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    ubyte[32] rxBuf;
    size_t txLen;
    size_t rxLen;
    ubyte[4] srcIp;
    ushort srcPort;

    // 1. Passive connection gets RST while still open, then 4-tuple is reused.
    int srv = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 4) == SocketError.ok);
    size_t syn1 = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            45200, 80, 1000, 0, TCP_SYN, 16384, null, frame[]);
    assert(e.tbl.ingest(frame[0 .. syn1], 1000, txBuf[]) > 0);
    uint s1Seq, s1Ack;
    ubyte s1Flags;
    tcpOf(txBuf[], s1Seq, s1Ack, s1Flags);
    int oldFd;
    assert(e.tbl.accept(srv, oldFd, srcIp, srcPort) == SocketError.ok);
    size_t ack1 = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            45200, 80, 1001, s1Seq + 1, TCP_ACK, 16384, null, frame[]);
    e.tbl.ingest(frame[0 .. ack1], 1010, txBuf[]);
    size_t rst1 = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            45200, 80, 1001, s1Seq + 1, TCP_RST | TCP_ACK, 16384, null, frame[]);
    e.tbl.ingest(frame[0 .. rst1], 1020, txBuf[]);
    assert(e.tbl.isOpen(oldFd));
    assert(e.tbl.activeTimersCount() == 0);

    size_t syn2 = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            45200, 80, 5000, 0, TCP_SYN, 16384, null, frame[]);
    assert(e.tbl.ingest(frame[0 .. syn2], 1030, txBuf[]) > 0);
    uint s2Seq, s2Ack;
    ubyte s2Flags;
    tcpOf(txBuf[], s2Seq, s2Ack, s2Flags);
    assert(s2Flags == (TCP_SYN | TCP_ACK));
    int newFd;
    assert(e.tbl.accept(srv, newFd, srcIp, srcPort) == SocketError.ok);
    size_t ack2 = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            45200, 80, 5001, s2Seq + 1, TCP_ACK, 16384, null, frame[]);
    e.tbl.ingest(frame[0 .. ack2], 1040, txBuf[]);
    assert(e.tbl.close(oldFd, 1050, txBuf[], txLen) == SocketError.ok);
    size_t d2 = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            45200, 80, 5001, s2Seq + 1, TCP_PSH | TCP_ACK, 16384,
            cast(const(ubyte)[]) "hi", frame[]);
    e.tbl.ingest(frame[0 .. d2], 1060, txBuf[]);
    assert(e.tbl.recvFrom(newFd, rxBuf[], rxLen, srcIp, srcPort) == SocketError.ok);
    assert(rxLen == 2 && rxBuf[0 .. 2] == "hi");

    // 2. connectTimeout detaches the timed-out slot and clears its timers.
    static ShimEnv e2;
    assert(e2.setup());
    int act = e2.tbl.socket(SocketType.stream);
    assert(e2.tbl.connect(act, e2.peerIp, 9090, 2000, txBuf[], txLen) == SocketError.wouldBlock);
    assert(e2.tbl.connectTimeout(10_000, 5_000) == 1);
    assert(e2.tbl.softError(act) == SocketError.timeout);
    assert(e2.tbl.activeTimersCount() == 0);
    assert(e2.tbl.close(act, 10_010, txBuf[], txLen) == SocketError.ok);
}

@("TCP: close after shutdownWrite with unread RX data sends RST+ACK and frees slot")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    size_t txLen;
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    assert(e.tbl.shutdownWrite(cli, 1020, txBuf[], txLen) == SocketError.ok);
    ingestAckTo(e, port, 40001, iss + 2, 16384, 1030, txBuf[]);
    size_t dlen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, iss + 2, TCP_PSH | TCP_ACK, 16384,
            cast(const(ubyte)[]) "unread", frame[]);
    e.tbl.ingest(frame[0 .. dlen], 1040, txBuf[]);
    assert(e.tbl.close(cli, 1050, txBuf[], txLen) == SocketError.ok);
    assert(txLen > 0);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == (TCP_RST | TCP_ACK));
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
}

@("TCP: data arriving after close on finPending slot emits RST and frees slot")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    size_t txLen;
    size_t wrote;
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 0, iss); // zero peer window defers send
    ushort port = e.tbl.localPortOf(cli);
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "hello", 1020, txBuf[], wrote,
            txLen) == SocketError.ok);
    assert(wrote == 5);
    assert(e.tbl.close(cli, 1030, txBuf[], txLen) == SocketError.ok);
    assert(e.tbl.activeRingsCount() == 1);
    size_t dlen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, iss + 1, TCP_PSH | TCP_ACK, 0, cast(const(ubyte)[]) "late", frame[]);
    assert(e.tbl.ingest(frame[0 .. dlen], 1040, txBuf[]) > 0);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert(flags == TCP_RST);
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
}

@("TCP: non-finPending send with unresolved ARP times out after probe cap")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    size_t txLen;
    size_t wrote;
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    e.stack.arp.markIncomplete(e.localIp, 1020);
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "payload", 1030, txBuf[], wrote,
            txLen) == SocketError.ok);
    assert(wrote == 7);
    ulong ms = 1030 + POSIX_TX_RETRY_MS;
    foreach (_; 0 .. POSIX_FIN_PUMP_PROBES_MAX)
    {
        assert(e.tbl.tickTimers(ms, txBuf[], txLen) == 1);
        ms += POSIX_TX_RETRY_MS;
    }
    assert(e.tbl.tickTimers(ms, txBuf[], txLen) == 1);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSED);
    assert(e.tbl.softError(cli) == SocketError.timeout);
    assert(e.tbl.activeTimersCount() == 0);
    assert(e.tbl.close(cli, ms, txBuf[], txLen) == SocketError.ok);
    assert(e.tbl.activeRingsCount() == 0);
}

@("TCP: shutdownRead discards later inbound data while keeping EOF and send")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    ubyte[32] rxBuf;
    size_t txLen;
    size_t rxLen;
    size_t wrote;
    ubyte[4] srcIp;
    ushort srcPort;
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);
    assert(e.tbl.shutdownRead(cli) == SocketError.ok);
    size_t dlen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, iss + 1, TCP_PSH | TCP_ACK, 16384,
            cast(const(ubyte)[]) "late", frame[]);
    e.tbl.ingest(frame[0 .. dlen], 1020, txBuf[]);
    assert(e.tbl.recvFrom(cli, rxBuf[], rxLen, srcIp, srcPort) == SocketError.ok);
    assert(rxLen == 0);
    assert(e.tbl.send(cli, cast(const(ubyte)[]) "ok", 1030, txBuf[], wrote, txLen) == SocketError
            .ok);
    assert(wrote == 2 && txLen > 0);
    assert(e.tbl.close(cli, 1040, txBuf[], txLen) == SocketError.ok);
}

@("TCP: dead half-open SYN_RECEIVED children are purged from listener backlog")
unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    size_t txLen;
    ubyte[4] srcIp;
    ushort srcPort;
    int srv = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 4) == SocketError.ok);

    // Churn 24 half-open SYNs (> TestLimits.maxTcpSockets = 16) in batches of 4.
    ulong now = 1000;
    foreach (batch; 0 .. 6)
    {
        foreach (k; 0 .. 4)
        {
            ushort sport = cast(ushort)(46000 + batch * 10 + k);
            size_t synLen = makeTcpFrame(e.localMac, e.localMac, e.peerIp,
                    e.localIp, sport, 80, 3000 + cast(uint)(batch * 10 + k), 0,
                    TCP_SYN, 16384, null, frame[]);
            assert(e.tbl.ingest(frame[0 .. synLen], now, txBuf[]) > 0);
        }
        assert(e.tbl.activeRingsCount() == 4);
        // Expire all 4 SYN_RECEIVED children via RexmtSyn backoff.
        foreach (_; 0 .. 4)
        {
            now += 64_000;
            reseed(e, now);
            while (e.tbl.tickTimers(now, txBuf[], txLen) > 0)
            {
            }
        }
        int dummy;
        if (batch % 2 == 0)
        {
            assert(e.tbl.accept(srv, dummy, srcIp, srcPort) == SocketError.wouldBlock);
            assert(e.tbl.activeRingsCount() == 0);
            assert(e.tbl.activeTimersCount() == 0);
        }
        // On odd batches, let spawnPassiveChild purge the full backlog directly.
    }
    int dummy;
    assert(e.tbl.accept(srv, dummy, srcIp, srcPort) == SocketError.wouldBlock);
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
}

@("TCP: passive SYN,ACK retries at 1 ms when emitSink is busy")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    size_t txLen;
    int srv = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 4) == SocketError.ok);

    afterCloseSinkCalls = 0;
    afterCloseSinkBusy = true;
    afterCloseSinkLastFlags = 0;
    afterCloseSinkLastAck = 0;
    e.tbl.setEmitSink(&afterCloseSink);
    scope (exit)
        e.tbl.setEmitSink(null);

    immutable uint peerIsn = 50000;
    size_t synLen = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            47001, 80, peerIsn, 0, TCP_SYN, 16384, null, frame[]);
    assert(e.tbl.ingest(frame[0 .. synLen], 1000, txBuf[]) == 0);
    assert(afterCloseSinkCalls == 1);
    assert(e.tbl.backlogWaiting(srv) == 1);

    // Still busy at +1 ms: keeps retrying every 1 ms without waiting for 1 s RTO.
    assert(e.tbl.tickTimers(1001, txBuf[], txLen) == 1);
    assert(afterCloseSinkCalls == 2);
    assert(afterCloseSinkLastFlags == (TCP_SYN | TCP_ACK));
    assert(afterCloseSinkLastAck == peerIsn + 1);

    // Sink opens at +2 ms: emits SYN,ACK and clears synBusyRetry.
    afterCloseSinkBusy = false;
    assert(e.tbl.tickTimers(1002, txBuf[], txLen) == 1);
    assert(afterCloseSinkCalls == 3);
    assert(afterCloseSinkLastFlags == (TCP_SYN | TCP_ACK));
    assert(afterCloseSinkLastAck == peerIsn + 1);

    // Complete handshake with peer ACK.
    size_t ackLen = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            47001, 80, peerIsn + 1, afterCloseSinkLastSeq + 1, TCP_ACK, 16384, null, frame[]);
    assert(e.tbl.ingest(frame[0 .. ackLen], 1003, txBuf[]) == 0);
    int child;
    ubyte[4] peerIp;
    ushort peerPort;
    assert(e.tbl.accept(srv, child, peerIp, peerPort) == SocketError.ok);
    TcpState st;
    assert(e.tbl.stateOf(child, st) && st == TcpState.ESTABLISHED);
}

@("TCP: SYN_RECEIVED bare SYN repeats SYN,ACK only when seq matches irs")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    ubyte[64] rxBuf;
    size_t rxLen;
    int srv = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 4) == SocketError.ok);

    immutable uint peerIsn = 60000;
    size_t synLen = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            47002, 80, peerIsn, 0, TCP_SYN, 16384, null, frame[]);
    size_t saLen = e.tbl.ingest(frame[0 .. synLen], 1000, txBuf[]);
    assert(saLen > 0);
    uint saSeq, saAck;
    ubyte saFlags;
    tcpOf(txBuf[0 .. saLen], saSeq, saAck, saFlags);
    assert(saFlags == (TCP_SYN | TCP_ACK));
    assert(saAck == peerIsn + 1);

    // Matching bare SYN (seq == irs) repeats SYN,ACK.
    size_t dupLen = e.tbl.ingest(frame[0 .. synLen], 1010, txBuf[]);
    assert(dupLen > 0);
    tcpOf(txBuf[0 .. dupLen], saSeq, saAck, saFlags);
    assert(saFlags == (TCP_SYN | TCP_ACK));
    assert(saAck == peerIsn + 1);

    // Shifted bare SYN (seq == irs + 1, as passt can send) gets a challenge ACK, not SYN,ACK.
    size_t badSynLen = makeTcpFrame(e.localMac, e.localMac, e.peerIp,
            e.localIp, 47002, 80, peerIsn + 1, 0, TCP_SYN, 16384, null, frame[]);
    size_t chLen = e.tbl.ingest(frame[0 .. badSynLen], 1020, txBuf[]);
    assert(chLen > 0);
    uint chSeq, chAck;
    ubyte chFlags;
    tcpOf(txBuf[0 .. chLen], chSeq, chAck, chFlags);
    assert(chFlags == TCP_ACK);
    assert(chAck == peerIsn + 1);

    // In-order ACK + request data at peerIsn + 1 delivers byte-exact payload.
    static immutable ubyte[] req = cast(immutable(ubyte)[]) "GET / HTTP/1.1\r\n\r\n";
    size_t dataLen = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            47002, 80, peerIsn + 1, saSeq + 1, TCP_ACK | TCP_PSH, 16384, req, frame[]);
    e.tbl.ingest(frame[0 .. dataLen], 1030, txBuf[]);
    int child;
    ubyte[4] peerIp;
    ushort peerPort;
    assert(e.tbl.accept(srv, child, peerIp, peerPort) == SocketError.ok);
    assert(e.tbl.recv(child, rxBuf[], rxLen) == SocketError.ok);
    assert(rxLen == req.length);
    assert(rxBuf[0 .. rxLen] == req);
}

@("TCP: RTO retransmit retries at 1 ms on sinkBusy without shifting backoff")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    size_t txLen;
    int srv = e.tbl.socket(SocketType.stream);
    assert(e.tbl.bind(srv, e.localIp, 80) == SocketError.ok);
    assert(e.tbl.listen(srv, 4) == SocketError.ok);

    immutable uint peerIsn = 70000;
    size_t synLen = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp,
            47003, 80, peerIsn, 0, TCP_SYN, 16384, null, frame[]);
    assert(e.tbl.ingest(frame[0 .. synLen], 1000, txBuf[]) > 0);

    // First RTO at +1000 ms (2000) hits sinkBusy: must retry at 2001, not 3000/4000.
    afterCloseSinkCalls = 0;
    afterCloseSinkBusy = true;
    afterCloseSinkLastFlags = 0;
    e.tbl.setEmitSink(&afterCloseSink);
    scope (exit)
        e.tbl.setEmitSink(null);

    assert(e.tbl.tickTimers(2000, txBuf[], txLen) == 1);
    assert(afterCloseSinkCalls == 1);
    assert(txLen == 0);

    // Still not due before +1 ms.
    assert(e.tbl.tickTimers(2000, txBuf[], txLen) == 0);

    // At 2001 ms (1 ms later), sink accepts the retry and emits SYN,ACK.
    afterCloseSinkBusy = false;
    assert(e.tbl.tickTimers(2001, txBuf[], txLen) == 1);
    assert(afterCloseSinkCalls == 2);
    assert(afterCloseSinkLastFlags == (TCP_SYN | TCP_ACK));
    assert(afterCloseSinkLastAck == peerIsn + 1);
}

@("TCP: fast-path inbound data without delack flushes queued TX bytes")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);

    afterCloseSinkCalls = 0;
    afterCloseSinkBusy = true;
    afterCloseSinkLastFlags = 0;
    afterCloseSinkLastSeq = 0;
    e.tbl.setEmitSink(&afterCloseSink);
    scope (exit)
        e.tbl.setEmitSink(null);

    // Queue TX payload while sink is busy: txSent remains 0 and armTxBusyRetry arms.
    ubyte[1514] txBuf;
    ubyte[1514] frame;
    size_t wrote, txLen;
    static immutable ubyte[] reply = cast(immutable(ubyte)[]) "HTTP/1.1 200 OK\r\n\r\n";
    assert(e.tbl.send(cli, reply, 1010, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == reply.length);
    assert(afterCloseSinkCalls == 1);

    // First inbound data segment (deferred ACK): attempts flush, stays armed on sinkBusy.
    size_t d1 = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, iss + 1, TCP_ACK | TCP_PSH, 16384,
            cast(const(ubyte)[]) "A", frame[]);
    assert(e.tbl.ingest(frame[0 .. d1], 1010, txBuf[]) == 0);
    assert(afterCloseSinkCalls == 2);

    // Second inbound data segment (!defer): sink is now open, so queued reply flushes immediately.
    afterCloseSinkBusy = false;
    size_t d2 = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40002, iss + 1, TCP_ACK | TCP_PSH, 16384,
            cast(const(ubyte)[]) "B", frame[]);
    assert(e.tbl.ingest(frame[0 .. d2], 1010, txBuf[]) == 0);
    assert(afterCloseSinkCalls == 3);
    assert((afterCloseSinkLastFlags & TCP_PSH) != 0);
    assert(afterCloseSinkLastSeq == iss + 1);
    assert(afterCloseSinkLastAck == 40003);
}

@("TCP: unbroken sinkBusy retries time out at POSIX_TX_BUSY_MAX_MS")
@trusted unittest
{
    import netkraft.posix.socket : POSIX_TX_BUSY_MAX_MS;

    // 1. Closing slot stuck on flushSegment sinkBusy times out after 30 s.
    static ShimEnv e1;
    assert(e1.setup());
    int cli = e1.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e1, cli, 1000, 16384, iss);

    afterCloseSinkCalls = 0;
    afterCloseSinkBusy = true;
    e1.tbl.setEmitSink(&afterCloseSink);
    scope (exit)
        e1.tbl.setEmitSink(null);

    ubyte[1514] txBuf;
    size_t wrote, txLen;
    assert(e1.tbl.send(cli, cast(const(ubyte)[]) "wedged", 1010, txBuf[], wrote,
            txLen) == SocketError.ok);
    assert(e1.tbl.close(cli, 1010, txBuf[], txLen) == SocketError.ok);
    assert(e1.tbl.activeRingsCount() == 1);

    // Just before 30 s: slot still retries without dropping.
    assert(e1.tbl.tickTimers(1010 + POSIX_TX_BUSY_MAX_MS - 1, txBuf[], txLen) == 1);
    assert(e1.tbl.activeRingsCount() == 1);

    // At 30 s of unbroken busy: slot drops and releases its rings and timers.
    assert(e1.tbl.tickTimers(1010 + POSIX_TX_BUSY_MAX_MS, txBuf[], txLen) == 1);
    assert(e1.tbl.activeRingsCount() == 0);
    assert(e1.tbl.activeTimersCount() == 0);

    // 2. RTO retransmit stuck on sinkBusy times out after 30 s.
    static ShimEnv e2;
    assert(e2.setup());
    e2.tbl.setEmitSink(null);
    int srv = e2.tbl.socket(SocketType.stream);
    assert(e2.tbl.bind(srv, e2.localIp, 80) == SocketError.ok);
    assert(e2.tbl.listen(srv, 4) == SocketError.ok);
    ubyte[1514] frame;
    size_t synLen = makeTcpFrame(e2.localMac, e2.localMac, e2.peerIp,
            e2.localIp, 47010, 80, 90000, 0, TCP_SYN, 16384, null, frame[]);
    assert(e2.tbl.ingest(frame[0 .. synLen], 1000, txBuf[]) > 0);
    afterCloseSinkCalls = 0;
    afterCloseSinkBusy = true;
    e2.tbl.setEmitSink(&afterCloseSink);
    assert(e2.tbl.tickTimers(2000, txBuf[], txLen) == 1);
    assert(e2.tbl.tickTimers(2000 + POSIX_TX_BUSY_MAX_MS - 1, txBuf[], txLen) == 1);
    assert(e2.tbl.activeRingsCount() == 1);
    assert(e2.tbl.tickTimers(2000 + POSIX_TX_BUSY_MAX_MS, txBuf[], txLen) == 1);
    assert(e2.tbl.activeTimersCount() == 0);

    // 3. Close-time synBusyRetry stuck on sinkBusy times out after 30 s.
    static ShimEnv e3;
    assert(e3.setup());
    int srv3 = e3.tbl.socket(SocketType.stream);
    assert(e3.tbl.bind(srv3, e3.localIp, 80) == SocketError.ok);
    assert(e3.tbl.listen(srv3, 4) == SocketError.ok);
    afterCloseSinkCalls = 0;
    afterCloseSinkBusy = true;
    e3.tbl.setEmitSink(&afterCloseSink);
    synLen = makeTcpFrame(e3.localMac, e3.localMac, e3.peerIp, e3.localIp,
            47011, 80, 91000, 0, TCP_SYN, 16384, null, frame[]);
    assert(e3.tbl.ingest(frame[0 .. synLen], 1000, txBuf[]) == 0);
    assert(e3.tbl.tickTimers(1001, txBuf[], txLen) == 1);
    assert(e3.tbl.activeRingsCount() == 1);
    assert(e3.tbl.tickTimers(1001 + POSIX_TX_BUSY_MAX_MS, txBuf[], txLen) == 1);
    assert(e3.tbl.activeTimersCount() == 0);
}

@("TCP: close-time abort RST defers via rstPending when emitSink is busy")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss;
    handshakePeer(e, cli, 1000, 16384, iss);
    ushort port = e.tbl.localPortOf(cli);

    ubyte[1514] txBuf;
    ubyte[1514] frame;
    size_t dlen = makeTcpFrame(e.localMac, e.localMac, e.localIp, e.localIp,
            8099, port, 40001, iss + 1, TCP_PSH | TCP_ACK, 16384,
            cast(const(ubyte)[]) "unread", frame[]);
    e.tbl.ingest(frame[0 .. dlen], 1010, txBuf[]);

    afterCloseSinkCalls = 0;
    afterCloseSinkBusy = true;
    afterCloseSinkLastFlags = 0;
    e.tbl.setEmitSink(&afterCloseSink);
    scope (exit)
        e.tbl.setEmitSink(null);

    size_t txLen;
    assert(e.tbl.close(cli, 1020, txBuf[], txLen) == SocketError.ok);
    assert(afterCloseSinkCalls == 1);
    assert(e.tbl.activeRingsCount() == 1); // retained for pending RST retry

    // Sink opens at +1 ms: emits deferred RST+ACK and releases slot.
    afterCloseSinkBusy = false;
    assert(e.tbl.tickTimers(1021, txBuf[], txLen) == 1);
    assert(afterCloseSinkCalls == 2);
    assert(afterCloseSinkLastFlags == (TCP_RST | TCP_ACK));
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
}

@(
        "TCP: close during SYN_SENT cancels the handshake when the abort RST cannot leave [ticket d54f7295cf]")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    size_t txLen;

    // A sink is installed, so a close-time reset that could leave would
    // flow through it. The peer never answers ARP, so it cannot.
    afterCloseSinkCalls = 0;
    afterCloseSinkBusy = false;
    e.tbl.setEmitSink(&afterCloseSink);
    scope (exit)
        e.tbl.setEmitSink(null);

    // Dial an on-link address whose ARP nobody answers: the SYN stays
    // ARP-pending and the handshake sits in SYN_SENT.
    static immutable ubyte[4] deadIp = [10, 0, 2, 99];
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    assert(e.tbl.connect(cli, deadIp, 7, 1000, txBuf[], txLen) == SocketError.wouldBlock);
    assert(e.tbl.activeRingsCount() == 1);
    immutable ushort cliPort = e.tbl.localPortOf(cli);
    assert(cliPort > 0);

    // Close cancels the handshake (ticket d54f7295cf). The abort reset
    // cannot leave through the same unresolved ARP, so retrying it only
    // held the slot, its local port, and its ARP traffic for
    // POSIX_RST_RETRY_MAX ticks. The slot and the port free right now.
    assert(e.tbl.close(cli, 1010, txBuf[], txLen) == SocketError.ok);
    assert(afterCloseSinkCalls == 0); // no frame reached the sink
    assert(e.tbl.activeRingsCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);
    TcpState st;
    assert(!e.tbl.stateOf(cli, st));

    // The local port carries a fresh dial right away.
    int cli2 = e.tbl.socket(SocketType.stream);
    assert(cli2 >= 0);
    assert(e.tbl.bind(cli2, e.localIp, cliPort) == SocketError.ok);
}

@("TCP: a shortened connect budget ends the active open with a sticky timeout [ticket f77768f0d1]")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    size_t txLen;

    // The budget knob drives the tt_conn_est deadline directly (ticket
    // d54f7295cf). The table default stays TCPTV_KEEP_INIT, which the
    // connect_1 pin above checks.
    e.tbl.setConnectTimeoutMs(250);
    assert(e.tbl.connectTimeoutMs() == 250);

    // A dial to an on-link address whose ARP nobody answers.
    static immutable ubyte[4] deadIp = [10, 0, 2, 98];
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    assert(e.tbl.connect(cli, deadIp, 7, 1000, txBuf[], txLen) == SocketError.wouldBlock);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.SYN_SENT);

    // One tick before the budget: the handshake is still alive.
    e.tbl.tickTimers(1249, txBuf[], txLen);
    assert(e.tbl.stateOf(cli, st) && st == TcpState.SYN_SENT);
    assert(e.tbl.softError(cli) == SocketError.ok);

    // The budget expiry runs the same path the 75 s default ends on
    // (ticket f77768f0d1): a sticky timeout the descriptor reports.
    e.tbl.tickTimers(1250, txBuf[], txLen);
    assert(e.tbl.softError(cli) == SocketError.timeout);
    assert((e.tbl.ready(cli) & READY_ERROR) != 0);
    assert((e.tbl.ready(cli) & READY_READABLE) != 0);
    assert(e.tbl.connectPoll(cli, 1251, txBuf[], txLen) == SocketError.timeout);

    // The caller can still close the descriptor cleanly.
    assert(e.tbl.close(cli, 1252, txBuf[], txLen) == SocketError.ok);
}

@("TCP: a repeat connect after a consumed error restarts the handshake [ticket a442a57094]")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    size_t txLen;

    // A short budget keeps the timed-out leg quick.
    e.tbl.setConnectTimeoutMs(250);

    // A dial whose handshake nobody answers ends with a sticky timeout.
    static immutable ubyte[4] deadIp = [10, 0, 2, 97];
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    assert(e.tbl.connect(cli, deadIp, 7, 1000, txBuf[], txLen) == SocketError.wouldBlock);
    e.tbl.tickTimers(1250, txBuf[], txLen);
    assert(e.tbl.softError(cli) == SocketError.timeout);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSED);

    // Old code: the descriptor was spent, so the repeat dial stayed
    // invalid forever (ticket a442a57094). New code: the same endpoint
    // restarts the handshake, like Linux. The time is past the ARP
    // retry interval, so the fresh request goes out.
    assert(e.tbl.connect(cli, deadIp, 7, 2500, txBuf[], txLen) == SocketError.wouldBlock);
    assert(e.tbl.softError(cli) == SocketError.ok); // the old error is gone
    assert(e.tbl.stateOf(cli, st) && st == TcpState.SYN_SENT);

    // The restarted dial reaches its own terminal state: a reset
    // refuses it with a fresh sticky error.
    immutable ushort cliPort = e.tbl.localPortOf(cli);
    assert(cliPort > 0);
    ubyte[1514] frame;
    size_t n = makeTcpFrame(e.localMac, e.localMac, deadIp, e.localIp, 7,
            cliPort, 0, 0, TCP_RST, 0, null, frame[]);
    e.tbl.ingest(frame[0 .. n], 2600, txBuf[]);
    assert(e.tbl.stateOf(cli, st) && st == TcpState.CLOSED);
    assert(e.tbl.softError(cli) == SocketError.connRefused);

    // A different endpoint stays invalid: the descriptor spent its dial
    // for a new address, like Linux.
    assert(e.tbl.connect(cli, e.localIp, 9, 2700, txBuf[], txLen) == SocketError.invalid);

    // The same endpoint restarts again after the refused error too.
    assert(e.tbl.connect(cli, deadIp, 7, 3600, txBuf[], txLen) == SocketError.wouldBlock);
    assert(e.tbl.stateOf(cli, st) && st == TcpState.SYN_SENT);

    // Only a terminal slot restarts: a repeat dial while the restarted
    // handshake runs is invalid, as before.
    assert(e.tbl.connect(cli, deadIp, 7, 3700, txBuf[], txLen) == SocketError.invalid);

    assert(e.tbl.close(cli, 3750, txBuf[], txLen) == SocketError.ok);
}

@("TCP: a second dial within the ARP retry window stays pending [ticket ba4c2aa9e1]")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    size_t txLen;

    static immutable ubyte[4] deadIp = [10, 0, 2, 95];
    int a = e.tbl.socket(SocketType.stream);
    assert(a >= 0);
    // The first dial emits the ARP request for the unresolved peer.
    assert(e.tbl.connect(a, deadIp, 7, 1000, txBuf[], txLen) == SocketError.wouldBlock);
    assert(txLen == 42);
    assert(txBuf[12 .. 14] == cast(const(ubyte)[])[0x08, 0x06]);

    // A second dial to the same next hop inside the retry window.
    // Old code: invalid (EINVAL), because no request was due. New
    // code: pending like the first dial, without a second request.
    int b = e.tbl.socket(SocketType.stream);
    assert(b >= 0);
    assert(e.tbl.connect(b, deadIp, 7, 1100, txBuf[], txLen) == SocketError.wouldBlock);
    assert(txLen == 0);
    TcpState st;
    assert(e.tbl.stateOf(b, st) && st == TcpState.SYN_SENT);
    assert(e.tbl.softError(b) == SocketError.ok);

    // Both pending dials close cleanly.
    assert(e.tbl.close(b, 1200, txBuf[], txLen) == SocketError.ok);
    assert(e.tbl.close(a, 1201, txBuf[], txLen) == SocketError.ok);
}

@("TCP: an ARP resolve re-sends the waiting SYN on the next tick [ticket caf8f79b52]")
@trusted unittest
{
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] txBuf;
    size_t txLen;

    // A dial whose ARP starts unresolved: the SYN waits, and the
    // request leaves.
    static immutable ubyte[4] coldIp = [10, 0, 2, 94];
    static immutable ubyte[6] coldMac = [0x02, 0x00, 0x00, 0x00, 0x05, 0x94];
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    assert(e.tbl.connect(cli, coldIp, 7, 1000, txBuf[], txLen) == SocketError.wouldBlock);
    assert(txLen == 42);

    // The neighbor teaches its MAC with its own ARP request. Old code
    // kept the waiting SYN until the base 1 s retransmit (ticket
    // caf8f79b52).
    ubyte[64] arp;
    size_t arpLen;
    assert(buildArpRequest(coldIp, coldMac, e.localIp, arp[], arpLen));
    e.tbl.ingest(arp[0 .. arpLen], 1050, txBuf[]);

    // The resolve pulls the retransmit clock to the next tick: the
    // SYN goes out now, not at the base retransmit second.
    assert(e.tbl.tickTimers(1051, txBuf[], txLen) == 1);
    assert(txBuf[12 .. 14] == cast(const(ubyte)[])[0x08, 0x00]);
    assert(txBuf[23] == IPPROTO_TCP);
    uint seq, ack;
    ubyte flags;
    tcpOf(txBuf[], seq, ack, flags);
    assert((flags & TCP_SYN) != 0);

    // The refused answer lands within the same tens of milliseconds,
    // far below the floor the cold dial used to take.
    immutable ushort cliPort = e.tbl.localPortOf(cli);
    assert(cliPort > 0);
    ubyte[1514] frame;
    size_t n = makeTcpFrame(e.localMac, e.localMac, coldIp, e.localIp, 7,
            cliPort, 0, 0, TCP_RST, 0, null, frame[]);
    e.tbl.ingest(frame[0 .. n], 1055, txBuf[]);
    assert(e.tbl.softError(cli) == SocketError.connRefused);

    assert(e.tbl.close(cli, 1056, txBuf[], txLen) == SocketError.ok);
}

/// Scans a frame's TCP option area for kind 34 (Fast Open). Returns the
/// option Length, or 0 when absent. cookie carries the option value
/// octets when present. (ticket 2fea09befc)
private ubyte tfoOptOf(const(ubyte)[] f, out ubyte[8] cookie) pure @nogc nothrow
{
    cookie = 0;
    immutable size_t ts = ETH_HLEN + IPV4_HLEN_MIN;
    immutable size_t hlen = cast(size_t)(f[ts + 12] >> 4) * 4;
    for (size_t o = ts + TCP_HLEN_MIN; o + 2 <= ts + hlen;)
    {
        immutable ubyte kind = f[o];
        if (kind == 0)
            break;
        if (kind == 1)
        {
            o += 1;
            continue;
        }
        immutable ubyte len = f[o + 1];
        if (len < 2)
            break;
        if (kind == 34)
        {
            immutable size_t vlen = len - 2;
            if (vlen > 0 && vlen <= 8)
                cookie[0 .. vlen] = f[o + 2 .. o + 2 + vlen];
            return len;
        }
        o += len;
    }
    return 0;
}

@(
        "TCP Fast Open: request grants kind 34, valid cookie opens early, forgery and malformed fall back")
unittest
{
    // Ticket 2fea09befc (RFC 7413 server stage): every branch of the
    // listener arm answers with the exact wire shape the RFC demands.
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] f, r;
    uint seq, ack;
    ubyte flags;
    ubyte[8] got;
    int srv = listenSrv(e);
    assert(srv >= 0);

    // Option round trip on the table: unset reads 0, set reads back,
    // 0 disables, a negative backlog is rejected.
    assert(e.tbl.fastOpenBacklog(srv) == 0);
    assert(e.tbl.setFastOpen(srv, 3) == SocketError.ok);
    assert(e.tbl.fastOpenBacklog(srv) == 3);
    assert(e.tbl.setFastOpen(srv, 0) == SocketError.ok);
    assert(e.tbl.fastOpenBacklog(srv) == 0);
    assert(e.tbl.setFastOpen(srv, -1) == SocketError.invalid);
    assert(e.tbl.setFastOpen(srv, 3) == SocketError.ok);

    immutable ulong t0 = 64_000UL; // cookie epoch 1

    // (A) Cookie request: SYN with kind 34 Length 2. The SYN,ACK
    // option area gains kind 34 Length 10 (RFC 7413 4.2.1), and the
    // value equals the stateless cookie for this tuple and epoch.
    static immutable ubyte[4] TFO_REQ = [34, 2, 1, 1];
    size_t n = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp,
            30100, 80, 1000, 0, TCP_SYN, 16384, TFO_REQ[], null, f[]);
    assert(e.tbl.ingest(f[0 .. n], t0, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_SYN | TCP_ACK) && ack == 1001);
    assert(tfoOptOf(r[], got) == 10);
    immutable FlowTuple tup1 = FlowTuple.fromBytes(e.localIp, 80, e.peerIp, 30100, IPPROTO_TCP);
    assert(tfoCookieFromBytes(got[]) == generateTfoCookieDefault(tup1, t0));
    assert(e.tbl.tfoStats.cookieIssued == 1);
    int acc;
    ubyte[4] pip;
    ushort pp;
    assert(e.tbl.accept(srv, acc, pip, pp) == SocketError.ok);
    assert(pp == 30100);

    // (B) Valid cookie + 64-octet request: early ESTABLISHED child.
    // The SYN,ACK acknowledges the delivered octets and carries no
    // cookie (RFC 7413 4.1.1.1), and the reader sees the data before
    // the handshake's final ACK (the whole point of the stage).
    immutable FlowTuple tup2 = FlowTuple.fromBytes(e.localIp, 80, e.peerIp, 30101, IPPROTO_TCP);
    ubyte[8] cwire;
    tfoCookieToBytes(generateTfoCookieDefault(tup2, t0), cwire);
    ubyte[12] tfoOpt;
    tfoOpt[0] = 34;
    tfoOpt[1] = 10;
    tfoOpt[2 .. 10] = cwire[];
    tfoOpt[10] = 1;
    tfoOpt[11] = 1;
    ubyte[64] hello;
    foreach (i, ref b; hello)
        b = cast(ubyte)(i ^ 0x5A);
    n = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp, 30101,
            80, 5000, 0, TCP_SYN, 16384, tfoOpt[], hello[], f[]);
    assert(e.tbl.ingest(f[0 .. n], t0 + 1, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_SYN | TCP_ACK) && ack == 5000 + 1 + 64);
    assert(tfoOptOf(r[], got) == 0); // no cookie on a granted open
    assert(e.tbl.accept(srv, acc, pip, pp) == SocketError.ok);
    assert(pp == 30101);
    TcpState st;
    assert(e.tbl.stateOf(acc, st) && st == TcpState.ESTABLISHED);
    ubyte[300] buf;
    size_t rn;
    assert(e.tbl.recv(acc, buf[], rn) == SocketError.ok);
    assert(rn == 64 && buf[0 .. 64] == hello[]);
    assert(e.tbl.recv(acc, buf[], rn) == SocketError.wouldBlock);
    assert(e.tbl.tfoStats.earlyAccepted == 1);
    assert(e.tbl.tfoStats.earlyDataBytes == 64);

    // (C) Forged cookie: the MAC does not authenticate this tuple.
    // The stack completes the plain handshake, carries no option in
    // the SYN,ACK, and discards the early data (RFC 7413 3.2.2).
    static immutable ubyte[8] FORGED = [
        0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33
    ];
    ubyte[12] forged;
    forged[0] = 34;
    forged[1] = 10;
    forged[2 .. 10] = FORGED[];
    forged[10] = 1;
    forged[11] = 1;
    ubyte[32] junk;
    junk[] = 0x77;
    n = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp, 30102,
            80, 7000, 0, TCP_SYN, 16384, forged[], junk[], f[]);
    assert(e.tbl.ingest(f[0 .. n], t0 + 2, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_SYN | TCP_ACK));
    assert(tfoOptOf(r[], got) == 0);
    assert(e.tbl.tfoStats.cookieRejected == 1);
    assert(e.tbl.accept(srv, acc, pip, pp) == SocketError.ok);
    assert(pp == 30102);
    assert(e.tbl.stateOf(acc, st) && st == TcpState.SYN_RECEIVED);
    assert(e.tbl.recv(acc, buf[], rn) == SocketError.wouldBlock); // data dropped

    // (D) Malformed kind 34 (odd Length): the option is ignored and
    // the SYN rides the plain path. No grant, no early child.
    static immutable ubyte[8] ODD_OPT = [34, 5, 1, 2, 3, 0, 1, 1];
    n = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp, 30103,
            80, 9000, 0, TCP_SYN, 16384, ODD_OPT[], null, f[]);
    assert(e.tbl.ingest(f[0 .. n], t0 + 3, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_SYN | TCP_ACK));
    assert(tfoOptOf(r[], got) == 0);
    assert(e.tbl.tfoStats.earlyAccepted == 1 && e.tbl.tfoStats.cookieRejected == 1);
    assert(e.tbl.accept(srv, acc, pip, pp) == SocketError.ok);
    assert(pp == 30103);
    assert(e.tbl.stateOf(acc, st) && st == TcpState.SYN_RECEIVED);

    // (E) 32-bit-truncated cookie (Length 6): verifies on its high
    // prefix (RFC 7413 4.1.1) and opens early with no data.
    immutable FlowTuple tup5 = FlowTuple.fromBytes(e.localIp, 80, e.peerIp, 30104, IPPROTO_TCP);
    ubyte[8] c5;
    tfoCookieToBytes(generateTfoCookieDefault(tup5, t0), c5);
    ubyte[8] truncOpt = [34, 6, 0, 0, 0, 0, 1, 1];
    truncOpt[2 .. 6] = c5[0 .. 4];
    n = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp, 30104,
            80, 1200, 0, TCP_SYN, 16384, truncOpt[], null, f[]);
    assert(e.tbl.ingest(f[0 .. n], t0 + 4, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_SYN | TCP_ACK) && ack == 1201);
    assert(e.tbl.accept(srv, acc, pip, pp) == SocketError.ok);
    assert(pp == 30104);
    assert(e.tbl.stateOf(acc, st) && st == TcpState.ESTABLISHED);
    assert(e.tbl.tfoStats.earlyAccepted == 2);

    // (F) Per-connection cap: the SYN offers MSS 100 and carries 200
    // octets. The child ring holds one MSS, and the SYN,ACK
    // acknowledges only the delivered hundred octets. The client
    // retransmits the rest once the connection is writable.
    immutable FlowTuple tup6 = FlowTuple.fromBytes(e.localIp, 80, e.peerIp, 30105, IPPROTO_TCP);
    ubyte[8] c6;
    tfoCookieToBytes(generateTfoCookieDefault(tup6, t0), c6);
    ubyte[16] mssOpt;
    mssOpt[0] = 2;
    mssOpt[1] = 4;
    mssOpt[2] = 0;
    mssOpt[3] = 100;
    mssOpt[4] = 34;
    mssOpt[5] = 10;
    mssOpt[6 .. 14] = c6[];
    mssOpt[14] = 1;
    mssOpt[15] = 1;
    ubyte[200] long200;
    foreach (i, ref b; long200)
        b = cast(ubyte)(i & 0xFF);
    n = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp, 30105,
            80, 4000, 0, TCP_SYN, 16384, mssOpt[], long200[], f[]);
    assert(e.tbl.ingest(f[0 .. n], t0 + 5, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_SYN | TCP_ACK) && ack == 4000 + 1 + 100);
    assert(e.tbl.accept(srv, acc, pip, pp) == SocketError.ok);
    assert(pp == 30105);
    assert(e.tbl.stateOf(acc, st) && st == TcpState.ESTABLISHED);
    assert(e.tbl.recv(acc, buf[], rn) == SocketError.ok);
    assert(rn == 100 && buf[0 .. 100] == long200[0 .. 100]);
    assert(e.tbl.recv(acc, buf[], rn) == SocketError.wouldBlock);
    assert(e.tbl.tfoStats.earlyDataBytes == 164);

    // (G) A plain SYN with no kind 34 at all still rides the plain
    // path (RFC 7413 4.1.1: the option is optional).
    n = makeTcpFrame(e.localMac, e.localMac, e.peerIp, e.localIp, 30106, 80,
            300, 0, TCP_SYN, 16384, null, f[]);
    assert(e.tbl.ingest(f[0 .. n], t0 + 6, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_SYN | TCP_ACK));
    assert(tfoOptOf(r[], got) == 0);
    // (B), (E), and (F) opened early. (A) issued the one cookie.
    assert(e.tbl.tfoStats.earlyAccepted == 3 && e.tbl.tfoStats.cookieIssued == 1);
}

@(
        "TCP Fast Open: the table early-data budget drops the first SYN over the cap and recovers next window")
unittest
{
    // Ticket 2fea09befc, shaped after the ICMP echo budget (ticket
    // 3294993c24): early data flows until the table has taken
    // TFO_EARLY_BUDGET_BYTES inside a window. The connection that
    // crosses the cap still opens early, but its payload waits for
    // the client retransmission, so one spoofed flood cannot push
    // unbounded bytes into sockets. The table under test uses the
    // runtime profile so dozens of connections fit the slot budget.
    enum BLimits = SocketLimits(16, 64, 32, 16384, 16384, 256, false, 32);
    static SocketTableT!BLimits big;
    static Ipv4Stack bstack;
    static UdpEndpointT!BLimits budp;
    static TcpEndpointT!BLimits btcp;
    Ipv4Config cfg;
    cfg.localIp = ShimEnv.localIp;
    cfg.netmask = [255, 255, 255, 0];
    cfg.gateway = ShimEnv.peerIp;
    cfg.localMac = ShimEnv.localMac;
    assert(bstack.init(cfg));
    bstack.arp.update(ShimEnv.localIp, ShimEnv.localMac, 1);
    bstack.arp.update(ShimEnv.peerIp, ShimEnv.localMac, 1);
    assert(big.link(&bstack, &budp, &btcp));

    int srv = big.socket(SocketType.stream);
    assert(srv >= 0);
    assert(big.bind(srv, ShimEnv.localIp, 80) == SocketError.ok);
    assert(big.listen(srv, 32) == SocketError.ok);
    assert(big.setFastOpen(srv, 8) == SocketError.ok);

    ubyte[1514] f, r;
    uint seq, ack;
    ubyte flags;
    immutable ulong t0 = 128_000UL;
    enum size_t PAY = 1400; // below the default MSS: full take each time
    enum size_t FULL = SocketTableT!BLimits.TFO_EARLY_BUDGET_BYTES / PAY; // takes that fit
    int accepted = 0, dropped = 0;
    for (int i = 0; i < cast(int) FULL + 2; i++)
    {
        immutable ushort sport = cast(ushort)(31000 + i);
        immutable FlowTuple tup = FlowTuple.fromBytes(ShimEnv.localIp, 80,
                ShimEnv.peerIp, sport, IPPROTO_TCP);
        ubyte[8] cw;
        tfoCookieToBytes(generateTfoCookieDefault(tup, t0), cw);
        ubyte[12] opt = [34, 10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1];
        opt[2 .. 10] = cw[];
        ubyte[PAY] pay;
        pay[] = cast(ubyte)(i & 0xFF);
        size_t n = makeTcpFrameOpts(ShimEnv.localMac, ShimEnv.localMac,
                ShimEnv.peerIp, ShimEnv.localIp, sport, 80,
                cast(uint)(1000 + i), 0, TCP_SYN, 16384, opt[], pay[], f[]);
        assert(big.ingest(f[0 .. n], t0 + cast(ulong) i, r[]) > 0);
        tcpOf(r[], seq, ack, flags);
        assert(flags == (TCP_SYN | TCP_ACK));
        if (ack == 1000 + cast(uint) i + 1 + PAY)
            accepted++;
        else
        {
            // Over budget: the SYN,ACK acknowledges only the SYN, and
            // the child opens with an empty ring.
            assert(ack == 1000 + cast(uint) i + 1);
            dropped++;
        }
        int acc;
        ubyte[4] pip;
        ushort pp;
        assert(big.accept(srv, acc, pip, pp) == SocketError.ok);
    }
    assert(accepted == cast(int) FULL);
    assert(dropped == 2);
    assert(big.tfoStats.earlyDataBytes == FULL * PAY);
    assert(big.tfoStats.earlyDataDropped == 2);
    assert(big.tfoStats.earlyAccepted == FULL + 2);

    // Next window (one second later): budget resets, data flows again.
    immutable FlowTuple tupN = FlowTuple.fromBytes(ShimEnv.localIp, 80,
            ShimEnv.peerIp, 31500, IPPROTO_TCP);
    ubyte[8] cw;
    tfoCookieToBytes(generateTfoCookieDefault(tupN, t0 + 2_000), cw);
    ubyte[12] opt = [34, 10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1];
    opt[2 .. 10] = cw[];
    ubyte[PAY] pay;
    pay[] = 0xEE;
    size_t n = makeTcpFrameOpts(ShimEnv.localMac, ShimEnv.localMac,
            ShimEnv.peerIp, ShimEnv.localIp, 31500, 80, 5000, 0, TCP_SYN,
            16384, opt[], pay[], f[]);
    assert(big.ingest(f[0 .. n], t0 + 2_000, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(ack == 5000 + 1 + PAY);
    assert(big.tfoStats.earlyDataBytes == FULL * PAY + PAY);

    // The last dropped child still opened early with an empty ring:
    // the connection is usable, only its first payload waits.
    immutable ushort lastSport = cast(ushort)(31000 + FULL + 1);
    int found = -1;
    foreach (fd; srv + 1 .. srv + 60)
    {
        ubyte[4] lip;
        ushort lp;
        if (big.localOf(fd, lip, lp) && lp == 80)
        {
            ubyte[4] pip2;
            ushort pp2;
            if (big.peerOf(fd, pip2, pp2) && pp2 == lastSport)
            {
                found = fd;
                break;
            }
        }
    }
    assert(found >= 0);
    TcpState st;
    assert(big.stateOf(found, st) && st == TcpState.ESTABLISHED);
    ubyte[PAY] buf;
    size_t rn;
    assert(big.recv(found, buf[], rn) == SocketError.wouldBlock);
}

@("TCP Fast Open: the arm steps aside at cookie load level and resumes below it")
unittest
{
    // Ticket 2fea09befc: load fallback. Past the cookie load level
    // the listener answers handshakes the way the load-adaptive
    // defense decides, and the Fast Open arm stays out of the way.
    static ShimEnv e;
    assert(e.setup());
    ubyte[1514] f, r;
    uint seq, ack;
    ubyte flags;
    ubyte[8] got;
    int srv = listenSrv(e);
    assert(srv >= 0);
    assert(e.tbl.setFastOpen(srv, 4) == SocketError.ok);

    static PolicyState pol;
    immutable ubyte[16] key = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
        0xDD, 0xEE, 0xFF, 0x00
    ];
    pol = PolicyState.init;
    pol.installKey(9, key);
    pol.synCookieEnabled = true;
    pol.setLoadLevel(3);
    e.tbl.attachPolicy(&pol);

    // Cookie load: a cookie-request SYN gets the stateless cookie
    // handshake, not a Fast Open grant.
    static immutable ubyte[4] TFO_REQ = [34, 2, 1, 1];
    size_t n = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp,
            30300, 80, 1000, 0, TCP_SYN, 16384, TFO_REQ[], null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 700, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_SYN | TCP_ACK));
    assert(tfoOptOf(r[], got) == 0); // no kind 34 under cookie load
    assert(pol.stats.synCookieSent == 1);
    assert(e.tbl.tfoStats.cookieIssued == 0);

    // Load relaxes: the Fast Open arm serves grants again.
    pol.setLoadLevel(1);
    n = makeTcpFrameOpts(e.localMac, e.localMac, e.peerIp, e.localIp, 30301,
            80, 2000, 0, TCP_SYN, 16384, TFO_REQ[], null, f[]);
    assert(e.tbl.ingest(f[0 .. n], 701, r[]) > 0);
    tcpOf(r[], seq, ack, flags);
    assert(flags == (TCP_SYN | TCP_ACK));
    assert(tfoOptOf(r[], got) == 10);
    assert(e.tbl.tfoStats.cookieIssued == 1);
}
