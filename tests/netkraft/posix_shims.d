/// POSIX socket shim integration tests (ticket cf2dc557f0). Every test
/// drives real frames through Ipv4Stack loopback: socket, bind,
/// listen, accept, connect, send, and recv round trips for UDP and
/// TCP; non-blocking wouldBlock paths; readiness transitions; the
/// accept backlog; and close semantics.
module netkraft.posix_shims;

import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp.endpoint : TcpEndpoint;
import netkraft.net.udp.endpoint : UdpEndpoint, UDP_RX_QUEUE_LEN;
import netkraft.net.wire.checksum : internetChecksum, tcpChecksum;
import netkraft.net.wire.endian : writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPV4_HLEN_MIN, IPPROTO_TCP,
    Ipv4Header, TCP_ACK, TCP_HLEN_MIN, TcpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader;
import netkraft.net.wire.slice : MutPacketSlice;
import netkraft.posix.epoll;
import netkraft.posix.socket;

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
    bool setup(bool resolve = true)
    {
        Ipv4Config cfg;
        cfg.localIp = localIp;
        cfg.netmask = [255, 255, 255, 0];
        cfg.gateway = peerIp;
        cfg.localMac = localMac;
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
    ShimTcpState st;
    assert(e.tbl.stateOf(cli, st) && st == ShimTcpState.established);
    assert(e.tbl.backlogWaiting(srv) == 1);
}

/// Builds one Ethernet/IPv4/TCP test frame with correct checksums for
/// hand-crafted inputs (zero windows, probes).
private size_t makeTcpFrame(const ref ubyte[6] dstMac, const ref ubyte[6] srcMac,
        const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, ushort srcPort,
        ushort dstPort, uint seq, uint ack, ubyte flags, ushort window,
        const(ubyte)[] payload, ubyte[] frame)
{
    immutable size_t tcpLen = TCP_HLEN_MIN + payload.length;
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
    th.setDataOffset(5);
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
    // Unresolved ARP: the send reports wouldBlock and leaves an ARP
    // request frame for the caller.
    static ShimEnv e;
    assert(e.setup(false));
    ubyte[1514] txBuf;
    size_t wrote, txLen;
    int cli = e.tbl.socket(SocketType.dgram);
    assert(e.tbl.sendTo(cli, e.peerIp, 53, cast(const(ubyte)[]) "dns", 5, txBuf[], wrote, txLen) == SocketError
            .wouldBlock);
    assert(wrote == 0 && txLen > 0); // ARP request written
    assert(isWouldBlock(SocketError.wouldBlock));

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
    ShimTcpState st;
    assert(e.tbl.stateOf(acc, st) && st == ShimTcpState.established);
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
    assert(e.tbl.stateOf(acc, st) && st == ShimTcpState.closeWait);

    // Server half closes too: its FIN lands on the ghost, not a reset.
    assert(e.tbl.close(acc, 107, txBuf[], txLen) == SocketError.ok);
    feed(e.tbl, txBuf[0 .. txLen], 108, 3);
    assert(!e.tbl.isOpen(acc));
    ShimTcpState srvSt;
    assert(e.tbl.stateOf(srv, srvSt) && srvSt == ShimTcpState.listen);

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
    ShimTcpState st;
    assert(e.tbl.stateOf(cli[0], st) && st == ShimTcpState.established);
    assert(e.tbl.stateOf(cli[2], st) && st == ShimTcpState.synSent);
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
    feed(e.tbl, txBuf[0 .. txLen], 402, 3);

    // Hand-crafted zero-window ACK from the peer freezes the window.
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
