// Regression tests for the 2026-12-13 TCP core audit tickets, fixed on
// branch fix/audit-tcp-core: RTO backoff tables and RttInf tick scale
// (74978079ca), reassembly compaction (0e4adcce1a), RFC 793 window
// updates and RFC 2018 SACK handling (deffa899f5), congestion-control
// overflow and zero-cwnd guards plus PAWS/options edges (b8c0db3996).
module netkraft.tcp_audit_fixes;

import netkraft.net.tcp.reassembly;
import netkraft.net.tcp.sack : SackScoreboard, sackBlocksAcceptable;
import netkraft.net.tcp.seq : SeqForeign;
import netkraft.net.tcp.options : OutOptions, SackBlock, writeOptions;
import netkraft.net.tcp.tcb : BSD_TCP_BACKOFFS, BSD_TCP_SYN_BACKOFFS, RttInf,
    RexmtTimer, TCPTV_MIN_TICKS, TCPTV_RTOBASE_TICKS, initialTcpCb, startRexmtTimer;
import netkraft.proto.types : RexmtMode;

@safe @nogc nothrow:

// ---------------------------------------------------------------------------
// Ticket 74978079ca: RTO backoff tables and RttInf tick scale
// ---------------------------------------------------------------------------

@("backoff tables are the exponential FreeBSD/Netsem lists")
unittest
{
    // RFC 6298 5.5 requires exponential backoff. The pinned model
    // tables (TCP1_params.lem tcp_syn_backoffs / tcp_backoffs) start
    // at 1, so the first retransmit keeps the base RTO.
    static assert(BSD_TCP_SYN_BACKOFFS == [
        1, 1, 1, 1, 1, 2, 4, 8, 16, 32, 64, 64
    ]);
    static assert(BSD_TCP_BACKOFFS == [
        1, 2, 4, 8, 16, 32, 64, 64, 64, 64, 64, 64
    ]);
}

@("initial RttInf values are milliseconds, matching the timer tick")
unittest
{
    // initialTcpCb must agree with startRexmtTimer's tick unit:
    // 1 tick = 1 ms. TCPTV_RTOBASE = 3 s and TCPTV_MIN = 1 s.
    immutable cb = initialTcpCb();
    assert(cb.t_rttinf.t_srtt == TCPTV_RTOBASE_TICKS);
    assert(cb.t_rttinf.t_srtt == 3_000);
    assert(cb.t_rttinf.t_rttmin == TCPTV_MIN_TICKS);
    assert(cb.t_rttinf.t_rttmin == 1_000);
}

@("first RTO equals the base RTO, not double it")
unittest
{
    // The shim estimator (posix/socket.d shimRttInf): srtt at
    // TCPTV_RTOBASE, rttvar 0, rttmin at TCPTV_MIN. Ticket 8da92f8137
    // needs a keep-alive stall of 3 s at the first retransmit, not 6 s.
    RttInf ri;
    ri.t_srtt = TCPTV_RTOBASE_TICKS;
    ri.t_rttmin = TCPTV_MIN_TICKS;
    RexmtTimer tt;
    startRexmtTimer(tt, ri, RexmtMode.Rexmt, 0, 500);
    assert(tt.deadline == 500 + 3_000);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 0, 500);
    assert(tt.deadline == 500 + 3_000);
}

@("RTO backoff grows exponentially up to the 64 s cap")
unittest
{
    RttInf ri;
    ri.t_srtt = TCPTV_RTOBASE_TICKS;
    ri.t_rttmin = TCPTV_MIN_TICKS;
    RexmtTimer tt;
    // Data shifts 0..11: interval = 3 s * [1,2,4,8,...] capped at
    // TCPTV_REXMTMAX = 64 s.
    enum uint[12] want = [
            3_000, 6_000, 12_000, 24_000, 48_000, 64_000, 64_000, 64_000,
            64_000, 64_000, 64_000, 64_000
        ];
    foreach (shift; 0 .. 12)
    {
        startRexmtTimer(tt, ri, RexmtMode.Rexmt, shift, 0);
        assert(tt.deadline == want[shift]);
    }
    // SYN table: the interval stays at the base for shifts 0..4, then
    // doubles per shift like the pinned tcp_syn_backoffs list.
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 4, 0);
    assert(tt.deadline == 3_000);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 5, 0);
    assert(tt.deadline == 6_000);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 8, 0);
    assert(tt.deadline == 48_000);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 11, 0);
    assert(tt.deadline == 64_000);
}

// ---------------------------------------------------------------------------
// Ticket 0e4adcce1a: reassembly compaction ordering
// ---------------------------------------------------------------------------

/// Delivery sink for these tests: counts delivered bytes. A struct
/// method delegate avoids closures, as in netkraft.net.tcp.reassembly.
private struct CountSink
{
    uint n;

    void put(const(ubyte)[] b) pure @nogc nothrow
    {
        n += cast(uint) b.length;
    }
}

@("out-of-order inserts keep working past REASM_CAPACITY cumulative bytes")
unittest
{
    // One round buffers 512 out-of-order bytes and delivers them by
    // filling the gap. Sixteen rounds already move more cumulative
    // bytes than the pool holds; before the fix the insert after
    // 8192 cumulative bytes failed with ReasmResult.capacity because
    // compact() sat behind the capacity check.
    ReassemblyBuf r;
    r.reset(SeqForeign(0));
    CountSink snk;
    ubyte[512] blk;
    blk[] = 9;
    uint at = 1;
    foreach (round; 0 .. 24)
    {
        assert(r.insert(SeqForeign(at), blk[], 2 * REASM_CAPACITY,
                &snk.put) == ReasmResult.buffered, "compaction wedge");
        assert(r.insert(SeqForeign(at - 1), blk[0 .. 1], 2 * REASM_CAPACITY,
                &snk.put) == ReasmResult.delivered);
        at += 513;
    }
    assert(snk.n == 24 * 513);
    assert(r.rcvNxt == SeqForeign(24 * 513));
    assert(!r.hasOutOfOrder());
}

@("compaction reclaims the whole pool for one large out-of-order run")
unittest
{
    // Buffer the full pool out of order, deliver it, then buffer a
    // fresh full-pool run. The delivered run leaves poolUsed at the
    // high-water mark; only compaction makes room again.
    ReassemblyBuf r;
    r.reset(SeqForeign(0));
    CountSink snk;
    ubyte[REASM_CAPACITY] big;
    big[] = 5;
    assert(r.insert(SeqForeign(1), big[], REASM_CAPACITY + 1, &snk.put) == ReasmResult.buffered);
    assert(r.insert(SeqForeign(0), big[0 .. 1], REASM_CAPACITY + 1,
            &snk.put) == ReasmResult.delivered);
    assert(r.buffered() == 0);
    // The pool reads as full until compact() reclaims it.
    assert(r.poolUsed == REASM_CAPACITY && r.poolHoles == REASM_CAPACITY);
    assert(r.insert(SeqForeign(REASM_CAPACITY + 2), big[], 4 * REASM_CAPACITY,
            &snk.put) == ReasmResult.buffered);
    assert(r.buffered() == REASM_CAPACITY);
    assert(r.advertise() == 0);
    // Coalesced delivery keeps the pooled bytes intact.
    CountSink drain;
    assert(r.insert(SeqForeign(REASM_CAPACITY + 1), big[0 .. 1],
            4 * REASM_CAPACITY, &drain.put) == ReasmResult.delivered);
    assert(drain.n == 1 + REASM_CAPACITY);
    assert(!r.hasOutOfOrder());
}
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp.endpoint : TcpEndpoint;
import netkraft.net.udp.endpoint : UdpEndpoint;
import netkraft.net.wire.checksum : internetChecksum, tcpChecksum;
import netkraft.net.wire.endian : writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPV4_HLEN_MIN, IPPROTO_TCP, Ipv4Header, TCP_ACK, TCP_HLEN_MIN, TCP_SYN, TcpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader;
import netkraft.net.wire.slice : MutPacketSlice;
import netkraft.posix.socket : ShimTimers, SocketError, SocketTable, SocketType;
import netkraft.proto.types : TcpState;

// ---------------------------------------------------------------------------
// Ticket deffa899f5: RFC 793 window updates and RFC 2018 SACK blocks
// ---------------------------------------------------------------------------

@("SackScoreboard.insert lowers the left edge on a left overlap")
unittest
{
    // RFC 2018 3: a SACK block covers [left, right). A block that
    // starts inside an existing block and ends before it still adds
    // new left-hand coverage; the old code dropped it.
    SackScoreboard s;
    assert(s.insert(2000, 3000));
    assert(s.insert(1500, 2500)); // left overlap on blocks[0]
    assert(s.n == 1 && s.blocks[0].left == 1500 && s.blocks[0].right == 3000);
    assert(s.sacked(SeqForeign(1600)) && s.sacked(SeqForeign(2999)));
    assert(!s.sacked(SeqForeign(1499)));
    // A block that spans the whole existing one replaces both edges.
    assert(s.insert(1000, 4000));
    assert(s.n == 1 && s.blocks[0].left == 1000 && s.blocks[0].right == 4000);
    // A left overlap that bridges to the next block merges all three.
    SackScoreboard t;
    assert(t.insert(1000, 1500));
    assert(t.insert(3000, 3500));
    assert(t.insert(1400, 3100));
    assert(t.n == 1 && t.blocks[0].left == 1000 && t.blocks[0].right == 3500);
}

@("sackBlocksAcceptable accepts RFC 2018 unsorted and merged blocks")
unittest
{
    // RFC 2018 section 4: the first block reports the most recently
    // transmitted segment, so the option may arrive unsorted. Only a
    // left edge below the cumulative ACK or a reversed block is
    // nonsense (RFC 2018 section 3).
    SackBlock[2] unsorted = [SackBlock(4000, 5000), SackBlock(2000, 3000)];
    assert(sackBlocksAcceptable(unsorted[], 1000));
    SackBlock[2] overlap = [SackBlock(2000, 4500), SackBlock(4000, 5000)];
    assert(sackBlocksAcceptable(overlap[], 1000));
    // The receiver merges both shapes through SackScoreboard.insert.
    SackScoreboard s;
    foreach (b; unsorted)
        assert(s.insert(b.left, b.right));
    assert(s.n == 2 && s.blocks[0].left == 2000 && s.blocks[1].left == 4000);
    // Nonsense stays refused.
    SackBlock[1] stale = [SackBlock(500, 1500)];
    assert(!sackBlocksAcceptable(stale[], 1000)); // left below rcv_nxt
    SackBlock[1] rev = [SackBlock(3000, 2000)];
    assert(!sackBlocksAcceptable(rev[], 1000));
    SackBlock[1] empty = [SackBlock(2000, 2000)];
    assert(!sackBlocksAcceptable(empty[], 1000));
}


private struct WinEnv
{
@safe @nogc nothrow:
    Ipv4Stack stack;
    UdpEndpoint udp;
    TcpEndpoint tcp;
    SocketTable tbl;
    static immutable ubyte[4] localIp = [10, 0, 2, 15];
    static immutable ubyte[4] peerIp = [10, 0, 2, 2];
    static immutable ubyte[6] localMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

    bool setup()
    {
        Ipv4Config cfg;
        cfg.localIp = localIp;
        cfg.netmask = [255, 255, 255, 0];
        cfg.gateway = peerIp;
        cfg.localMac = localMac;
        if (!stack.init(cfg))
            return false;
        // Loopback identities share one MAC on this virtual link.
        stack.arp.update(localIp, localMac, 1);
        stack.arp.update(peerIp, localMac, 1);
        return tbl.link(&stack, &udp, &tcp);
    }
}

/// Builds one Ethernet/IPv4/TCP peer frame with correct checksums.
private size_t makeWinFrame(const ref ubyte[4] srcIp, const ref ubyte[4] dstIp,
        ushort srcPort, ushort dstPort, uint seq, uint ack, ubyte flags,
        ushort window, const(ubyte)[] payload, ubyte[] frame)
{
    immutable size_t tcpLen = TCP_HLEN_MIN + payload.length;
    immutable size_t totalLen = IPV4_HLEN_MIN + tcpLen;
    immutable size_t frameLen = ETH_HLEN + totalLen;
    if (frame.length < frameLen)
        return 0;

    EthHeader eth;
    eth.dstMac = WinEnv.localMac;
    eth.srcMac = WinEnv.localMac;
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
    th.setDataOffset(cast(ubyte)(TCP_HLEN_MIN / 4));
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
    writeU16BE(frame[tcpStart + 16 .. tcpStart + 18],
            tcpChecksum(srcIp, dstIp, frame[tcpStart .. tcpStart + tcpLen]));
    writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12],
            internetChecksum(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));
    return frameLen;
}

/// Connect to port 8099 and answer with a SYN,ACK that advertises
/// `window`. Returns through `iss` the stack initial sequence number.
private void handshakeWin(ref WinEnv e, int cli, uint peerSeq, ushort window,
        ref uint iss)
{
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.connect(cli, e.localIp, 8099, 1000, txBuf[], txLen)
            == SocketError.wouldBlock);
    uint sndUna, sndNxt, rcvNxt;
    assert(e.tbl.seqOf(cli, iss, sndUna, sndNxt, rcvNxt));
    ubyte[1514] frame;
    immutable size_t flen = makeWinFrame(e.localIp, e.localIp, 8099,
            e.tbl.localPortOf(cli), peerSeq, iss + 1, TCP_SYN | TCP_ACK,
            window, null, frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 1010, txBuf[]) > 0);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.ESTABLISHED);
}

/// One pure ACK from sequence `peerSeq`, answering up to `ack`.
/// Returns the emitted frame length.
private size_t ingestWinAck(ref WinEnv e, int cli, uint peerSeq, uint ack,
        ushort window, ulong ms, ubyte[] reply)
{
    ubyte[1514] frame;
    immutable size_t flen = makeWinFrame(e.localIp, e.localIp, 8099,
            e.tbl.localPortOf(cli), peerSeq, ack, TCP_ACK, window, null,
            frame[]);
    assert(flen > 0);
    return e.tbl.ingest(frame[0 .. flen], ms, reply);
}

@("a partial ACK carries a window update that the shim must take")
unittest
{
    // RFC 793 3.9: the send window follows the peer's last reliable
    // segment, not only the segment that empties our send queue. Peer
    // window 10, twenty queued octets: the first ten go, and a
    // partial ACK that reopens the window must release the rest.
    // The pre-fix gate (full ACK only) kept the ten-byte cap and
    // stalled the queue. Ticket deffa899f5.
    static WinEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakeWin(e, cli, 40000, 10, iss);

    ubyte[1514] txBuf;
    size_t wrote, txLen;
    ubyte[20] payload;
    payload[] = 7;
    assert(e.tbl.send(cli, payload[], 1100, txBuf[], wrote, txLen)
            == SocketError.ok);
    assert(wrote == 20);
    assert(txLen == 54 + 10); // the peer window caps the first flush

    // A partial ACK (5 of the 10 octets on the wire) with window
    // 65535: the window opens and the rest of the queue flushes in
    // the same segment.
    immutable size_t n = ingestWinAck(e, cli, 40001, iss + 6, 65535, 1200,
            txBuf[]);
    assert(n == 54 + 10);
    assert(txBuf[54 .. 64] == cast(const(ubyte)[])[7, 7, 7, 7, 7, 7, 7, 7, 7, 7]);
}

@("a stale duplicate ACK must not shrink the send window")
unittest
{
    // The mirror of the same rule: a segment that repeats the window
    // image without new progress cannot move the window down, so a
    // window-zero image of an old ACK cannot stall the connection or
    // arm the persist timer. Ticket deffa899f5.
    static WinEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    uint iss;
    handshakeWin(e, cli, 40000, 65535, iss);

    ubyte[1514] txBuf;
    size_t wrote, txLen;
    ubyte[8] payload;
    payload[] = 3;
    assert(e.tbl.send(cli, payload[], 1100, txBuf[], wrote, txLen)
            == SocketError.ok);
    assert(txLen == 54 + 8);
    // The pure ACK from the peer needs no answer frame: the queue
    // drained and the RTO timer stops with it.
    assert(ingestWinAck(e, cli, 40001, iss + 9, 65535, 1200, txBuf[]) == 0);
    ShimTimers t;
    assert(e.tbl.timersOf(cli, t) && !t.rexmtArmed && !t.persistArmed);

    // A duplicate of that ACK with window 0 carries no new progress:
    // the window stands, so no persist timer arms and more data
    // still leaves immediately.
    assert(ingestWinAck(e, cli, 40001, iss + 9, 0, 1300, txBuf[]) == 0);
    assert(e.tbl.timersOf(cli, t) && !t.persistArmed);
    assert(e.tbl.send(cli, payload[], 1400, txBuf[], wrote, txLen)
            == SocketError.ok);
    assert(wrote == 8 && txLen == 54 + 8);
}
