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
import netkraft.net.tcp.tcb : BSD_TCP_BACKOFFS, BSD_TCP_SYN_BACKOFFS, RttInf, RexmtTimer,
    RFC6298_INITIAL_RTO_TICKS, TCPTV_MIN_TICKS, TCPTV_RTOBASE_TICKS,
    initialTcpCb, startRexmtTimer;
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
    // TCPTV_RTOBASE, rttvar 0, rttmin at TCPTV_MIN. The seed never
    // reaches the timer while the sample is unmeasured: RFC 6298 2.3
    // clamps the base to the 1 s initial RTO (ticket 8da92f8137).
    RttInf ri;
    ri.t_srtt = TCPTV_RTOBASE_TICKS;
    ri.t_rttmin = TCPTV_MIN_TICKS;
    RexmtTimer tt;
    startRexmtTimer(tt, ri, RexmtMode.Rexmt, 0, 500);
    assert(tt.deadline == 500 + 1_000);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 0, 500);
    assert(tt.deadline == 500 + 1_000);
}

@("RTO backoff grows exponentially up to the 64 s cap")
unittest
{
    RttInf ri;
    ri.t_srtt = TCPTV_RTOBASE_TICKS;
    ri.t_rttmin = TCPTV_MIN_TICKS;
    RexmtTimer tt;
    // Unmeasured connections program the 1 s RFC base (ticket
    // 8da92f8137). Data shifts 0..11: interval = 1 s * [1,2,4,8,...]
    // capped at TCPTV_REXMTMAX = 64 s.
    enum uint[12] want = [
            1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 64_000, 64_000,
            64_000, 64_000, 64_000
        ];
    foreach (shift; 0 .. 12)
    {
        startRexmtTimer(tt, ri, RexmtMode.Rexmt, shift, 0);
        assert(tt.deadline == want[shift]);
    }
    // Unmeasured SYN retransmits follow the exponential table on the
    // 1 s RFC base (ticket b74518d85d, RFC 6298 2.1 and 5.5): the
    // fixed SYN list applies only once a measured sample exists.
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 1, 0);
    assert(tt.deadline == 2_000);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 4, 0);
    assert(tt.deadline == 16_000);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 5, 0);
    assert(tt.deadline == 32_000);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 8, 0);
    assert(tt.deadline == 64_000);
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
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPV4_HLEN_MIN, IPPROTO_TCP, Ipv4Header, TCP_ACK,
    TCP_HLEN_MIN, TCP_SYN, TcpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader;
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
    writeU16BE(frame[tcpStart + 16 .. tcpStart + 18], tcpChecksum(srcIp, dstIp,
            frame[tcpStart .. tcpStart + tcpLen]));
    writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12],
            internetChecksum(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));
    return frameLen;
}

/// Connect to port 8099 and answer with a SYN,ACK that advertises
/// `window`. Returns through `iss` the stack initial sequence number.
private void handshakeWin(ref WinEnv e, int cli, uint peerSeq, ushort window, ref uint iss)
{
    ubyte[1514] txBuf;
    size_t txLen;
    assert(e.tbl.connect(cli, e.localIp, 8099, 1000, txBuf[], txLen) == SocketError.wouldBlock);
    uint sndUna, sndNxt, rcvNxt;
    assert(e.tbl.seqOf(cli, iss, sndUna, sndNxt, rcvNxt));
    ubyte[1514] frame;
    immutable size_t flen = makeWinFrame(e.localIp, e.localIp, 8099,
            e.tbl.localPortOf(cli), peerSeq, iss + 1, TCP_SYN | TCP_ACK, window, null, frame[]);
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
            e.tbl.localPortOf(cli), peerSeq, ack, TCP_ACK, window, null, frame[]);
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
    assert(e.tbl.send(cli, payload[], 1100, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 20);
    assert(txLen == 54 + 10); // the peer window caps the first flush

    // A partial ACK (5 of the 10 octets on the wire) with window
    // 65535: the window opens and the rest of the queue flushes in
    // the same segment.
    immutable size_t n = ingestWinAck(e, cli, 40001, iss + 6, 65535, 1200, txBuf[]);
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
    assert(e.tbl.send(cli, payload[], 1100, txBuf[], wrote, txLen) == SocketError.ok);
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
    assert(e.tbl.send(cli, payload[], 1400, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == 8 && txLen == 54 + 8);
}

import netkraft.net.tcp.congestion : CUBIC_FP, CcAck, CcState, BbrMode,
    cubicTargetMss, icbrt, onAck;
import netkraft.net.tcp.endpoint : EndpointRfc;
import netkraft.net.tcp.options : RcvOptions, parseOptions, pawsAccept;
import netkraft.net.tcp.seq : SeqLocal;
import netkraft.net.tcp.tcb : TcpCb;
import netkraft.meta.config : CongestionAlgo;

// ---------------------------------------------------------------------------
// Ticket b8c0db3996: congestion-control overflow and zero guards,
// PAWS refresh, option padding, and slot reset
// ---------------------------------------------------------------------------

/// Control block for the congestion tests: `cwnd` and `ssthresh` set
/// the slow-start or congestion-avoidance branch.
private TcpCb ccCb(const uint cwnd, const uint ssthresh, const uint mss) pure @nogc nothrow
{
    TcpCb cb;
    cb.snd_cwnd = cwnd;
    cb.snd_ssthresh = ssthresh;
    cb.snd_una = SeqLocal(0);
    cb.snd_nxt = SeqLocal(cwnd);
    cb.snd_max = SeqLocal(cwnd);
    cb.snd_recover = SeqLocal(0);
    cb.t_maxseg = mss;
    return cb;
}

@("CUBIC clamps a huge elapsed time instead of wrapping the cube")
unittest
{
    // W_cubic(t) = C (t - K)^3 + W_max in fixed point. Past the clamp
    // the cube must stop growing: an uncapped ulong wraps and the
    // target lands below W_max (ticket b8c0db3996).
    immutable uint wmax = 1000;
    immutable ulong kFp = icbrt(3 * wmax / 4) * CUBIC_FP;
    assert(cubicTargetMss(wmax, kFp) == wmax); // unchanged below the clamp
    immutable uint a = cubicTargetMss(wmax, 4_000_000_000_000UL);
    immutable uint b = cubicTargetMss(wmax, 9_000_000_000_000UL);
    assert(a == b); // both sit on the clamp
    assert(a > wmax); // the clamp stays above the plateau
    assert(cubicTargetMss(0, b) == 0); // no loss history: no target
}

@("CUBIC ignores an RTT boundary while srtt is unknown")
unittest
{
    // srttTicks 0 means no smoothed RTT yet. The RTT-boundary update
    // divides by it, so it must bail out instead of trapping.
    TcpCb cb = ccCb(70_000, 1_073_725_440, 1000);
    CcState st;
    st.wmaxMss = 100;
    st.lossTick = 0;
    onAck(cb, st, CongestionAlgo.cubic, CcAck(1000, 70_000, 69_000, 1000, 0, 50_000));
    assert(cb.snd_cwnd == 70_000); // untouched, and no divide by zero
    // One tick of srtt resumes the boundary update path.
    onAck(cb, st, CongestionAlgo.cubic, CcAck(1000, 70_000, 69_000, 1000, 1, 50_000));
    assert(cb.snd_cwnd >= 70_000);
}

@("NewReno congestion avoidance keeps a positive increment")
unittest
{
    // RFC 5681 3.1 grows by MSS*MSS/cwnd. That quotient truncates to
    // zero once cwnd passes MSS^2, so a large window must still
    // advance by one byte, and a zero cwnd must not divide
    // (ticket b8c0db3996).
    TcpCb cb = ccCb(4_000_000_000, 1_073_725_440, 1000);
    CcState st;
    onAck(cb, st, CongestionAlgo.newReno, CcAck(1000, 4_000_000_000, 3_999_999_000, 1000, 10, 1));
    assert(cb.snd_cwnd == 4_000_000_001); // floor of one byte
    // A cwnd of zero cannot divide: the step becomes one segment.
    TcpCb z = ccCb(0, 0, 1460);
    onAck(z, st, CongestionAlgo.newReno, CcAck(1460, 0, 0, 1460, 10, 2));
    assert(z.snd_cwnd == 1460);
    // The normal path is unchanged: 1_000_000 / 8000 = 125.
    TcpCb n = ccCb(8000, 8000, 1000);
    onAck(n, st, CongestionAlgo.newReno, CcAck(1000, 8000, 7000, 1000, 10, 3));
    assert(n.snd_cwnd == 8125);
}

@("BBR cwnd target never pins the window to zero")
unittest
{
    // The mode branches assign cwndTarget straight to cb.snd_cwnd.
    // With no BDP in the model yet, or a gain product under one
    // segment, the floor of one MSS keeps the sender probing
    // (ticket b8c0db3996). The probe ACKs carry no new octets, so
    // they leave the bandwidth filter alone.
    TcpCb cb = ccCb(50_000, 1_073_725_440, 1500);
    CcState st;
    st.bbr.mode = BbrMode.probeBw;
    st.bbr.btlBwBps = 500; // BDP = 500 B/s * 1 ms = 0 bytes
    st.bbr.rtpropTicks = 1;
    onAck(cb, st, CongestionAlgo.bbr, CcAck(0, 40_000, 40_000, 1500, 1, 5));
    assert(cb.snd_cwnd == 1500); // one MSS, not zero
    assert(st.bbr.btlBwBps == 500);

    // ProbeRTT exit multiplies a two-byte BDP by 1.25: also under one
    // segment, and the floor applies there too.
    TcpCb cb2 = ccCb(50_000, 1_073_725_440, 1500);
    CcState st2;
    st2.bbr.mode = BbrMode.probeRtt;
    st2.bbr.btlBwBps = 2000; // BDP = 2 bytes
    st2.bbr.rtpropTicks = 1;
    st2.bbr.probeRttUntil = 1; // the ProbeRTT window is over
    onAck(cb2, st2, CongestionAlgo.bbr, CcAck(0, 40_000, 40_000, 1500, 1, 5));
    assert(st2.bbr.mode == BbrMode.probeBw);
    assert(cb2.snd_cwnd == 1500);
}

@("pawsAccept keeps the recent window open while timestamps arrive")
unittest
{
    // RFC 7323 4.2.4.2: the age clock measures silence, not the life
    // of the connection. An accepted timestamp — younger or equal —
    // refreshes it, so the window cannot expire while segments keep
    // it current (ticket b8c0db3996).
    uint recent = 0;
    bool open_ = false;
    ulong opened = 0;
    enum ulong fourMin = 240_000;
    assert(pawsAccept(recent, open_, opened, true, 1000, 0, fourMin));
    assert(open_ && recent == 1000 && opened == 0);
    // An equal timestamp is acceptable and refreshes the clock.
    assert(pawsAccept(recent, open_, opened, true, 1000, 200_000, fourMin));
    assert(recent == 1000 && opened == 200_000);
    // 40 s later the window is still young: a stale value drops.
    assert(!pawsAccept(recent, open_, opened, true, 999, 240_001, fourMin));
    // A younger timestamp refreshes too.
    assert(pawsAccept(recent, open_, opened, true, 1001, 240_002, fourMin));
    assert(recent == 1001 && opened == 240_002);
    // Real silence still ages the window out (case 3).
    assert(pawsAccept(recent, open_, opened, true, 500, 500_000, fourMin));
    assert(recent == 500 && opened == 500_000);
}

@("writeOptions always returns a four-byte aligned length")
unittest
{
    // RFC 793 3.1: the option area is a whole number of 32-bit words.
    // The ten-byte timestamp made every set without SACK-OK land two
    // bytes off a word (ticket b8c0db3996).
    SackBlock[1] blocks = [SackBlock(1000, 2000)];
    foreach (withTs; [false, true])
        foreach (withSackOK; [false, true])
            foreach (withWs; [false, true])
                foreach (withMss; [false, true])
                    foreach (withSack; [false, true])
                    {
                        OutOptions o;
                        o.withTs = withTs;
                        o.tsval = 42;
                        o.tsecr = 7;
                        o.withSackOK = withSackOK;
                        o.withWs = withWs;
                        o.ws = 4;
                        o.withMss = withMss;
                        o.mss = 1460;
                        if (withSack)
                            o.sack = blocks[];
                        ubyte[64] buf;
                        auto view = buf[];
                        immutable uint n = writeOptions(o, view);
                        assert((n & 3) == 0, "unaligned option area");
                        RcvOptions r;
                        assert(parseOptions(buf[0 .. n], r));
                        assert(!r.stoppedEarly);
                        assert(r.hasTs == withTs && r.hasWs == withWs);
                        assert(r.hasMss == withMss && r.sackPermitted == withSackOK);
                        assert(r.nSack == (withSack ? 1 : 0));
                        assert(!withTs || (r.tsval == 42 && r.tsecr == 7));
                    }
    // A buffer that cannot hold the timestamp padding still encodes
    // the ten timestamp bytes it does hold.
    OutOptions o;
    o.withTs = true;
    o.tsval = 9;
    ubyte[10] tight;
    auto tightView = tight[];
    assert(writeOptions(o, tightView) == 10);
}

@("resetSlot clears PAWS, SACK, and congestion state for a reused sid")
unittest
{
    // A caller that reuses a socket id must not inherit the old PAWS
    // window, SACK scoreboard, scales, or congestion history (ticket
    // b8c0db3996).
    TcpEndpoint ep;
    assert(ep.pawsAcceptFor(7, true, 4000));
    EndpointRfc* r = ep.rfcFor(7);
    assert(r !is null && r.tsRecentOpen && r.tsRecent == 4000);
    r.peerWs = true;
    r.peerTs = true;
    r.peerSackPermitted = true;
    r.sndScale = 3;
    r.sack.insert(1000, 2000);
    r.cc.inRecovery = true;
    r.cc.wmaxMss = 40;
    ReassemblyBuf* rb = ep.reassemblyFor(7);
    assert(rb !is null);
    CountSink sink;
    ubyte[4] blob = [1, 2, 3, 4];
    assert(rb.insert(SeqForeign(11), blob[], 4096, &sink.put) == ReasmResult.buffered);

    ep.resetSlot(7);
    EndpointRfc* n = ep.rfcFor(7);
    assert(n !is null && !n.tsRecentOpen && n.tsRecent == 0);
    assert(!n.peerWs && !n.peerTs && !n.peerSackPermitted && n.sndScale == 0);
    assert(n.sack.n == 0);
    assert(!n.cc.inRecovery && n.cc.wmaxMss == 0);
    assert(ep.reassemblyFor(7).buffered() == 0);
    // An out-of-range id does nothing.
    ep.resetSlot(TcpEndpoint.MAX_ENDPOINT_SOCKETS);
    // The fresh slot re-opens its PAWS window on the first timestamp.
    assert(ep.pawsAcceptFor(7, true, 5));
    assert(ep.rfcFor(7).tsRecent == 5);
}

// ---------------------------------------------------------------------------
// Ticket 8da92f8137: RFC 6298 2.3 initial RTO for unmeasured srtt
// ---------------------------------------------------------------------------

@("an unmeasured connection arms the data RTO at 1000 ms")
unittest
{
    // The wrk failure class: a connection with no RTT sample must
    // retransmit inside the client 2 s timeout. The shim estimator is
    // the unmeasured case (posix/socket.d shimRttInf).
    RttInf ri;
    ri.t_srtt = TCPTV_RTOBASE_TICKS; // the seed must NOT reach the timer
    ri.t_rttmin = TCPTV_MIN_TICKS;
    RexmtTimer tt;
    startRexmtTimer(tt, ri, RexmtMode.Rexmt, 0, 700);
    assert(tt.armed && tt.shift == 0);
    assert(tt.deadline == 700 + RFC6298_INITIAL_RTO_TICKS);
    assert(tt.deadline == 1_700);
}

@("the first SYN retransmit also arms at 1000 ms")
unittest
{
    // The SYN is exactly the unmeasured case: the first connect
    // retransmit moves with the clamp (RexmtSyn mode).
    RttInf ri;
    ri.t_srtt = TCPTV_RTOBASE_TICKS;
    ri.t_rttmin = TCPTV_MIN_TICKS;
    RexmtTimer tt;
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 0, 1_000);
    assert(tt.mode == RexmtMode.RexmtSyn && tt.deadline == 2_000);
    // Shift 1 already doubles the base: exponential SYN backoff on
    // the 1 s clamp (ticket b74518d85d, RFC 6298 5.5).
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 1, 1_000);
    assert(tt.deadline == 3_000);
}

@("the second unmeasured retransmit doubles per the table")
unittest
{
    // Backoff keeps the pinned shape from the new base: 1000, 2000,
    // 4000, ... (data list multipliers 1, 2, 4).
    RttInf ri;
    ri.t_srtt = TCPTV_RTOBASE_TICKS;
    ri.t_rttmin = TCPTV_MIN_TICKS;
    RexmtTimer tt;
    startRexmtTimer(tt, ri, RexmtMode.Rexmt, 1, 1_700);
    assert(tt.deadline == 1_700 + 2_000);
    startRexmtTimer(tt, ri, RexmtMode.Rexmt, 2, 3_700);
    assert(tt.deadline == 3_700 + 4_000);
}

@("a measured sample switches the timer to srtt + 4 rttvar")
unittest
{
    // Once updateRtt sets tf_srtt_valid the clamp is gone: the
    // interval uses the measured estimate, floor and cap as before.
    RttInf ri;
    ri.t_srtt = 1_500;
    ri.t_rttvar = 200; // 1500 + 4 * 200 = 2300 > floor and clamp
    ri.t_rttmin = TCPTV_MIN_TICKS;
    ri.tf_srtt_valid = true;
    RexmtTimer tt;
    startRexmtTimer(tt, ri, RexmtMode.Rexmt, 0, 0);
    assert(tt.deadline == 2_300);
    // Backoff multiplies the measured base, not the clamp.
    startRexmtTimer(tt, ri, RexmtMode.Rexmt, 1, 0);
    assert(tt.deadline == 4_600);
    // A measured sum under the floor still takes the floor.
    ri.t_srtt = 600;
    ri.t_rttvar = 50; // 800 < 1000
    startRexmtTimer(tt, ri, RexmtMode.Rexmt, 0, 0);
    assert(tt.deadline == TCPTV_MIN_TICKS);
}

// ---------------------------------------------------------------------------
// Ticket b74518d85d: SYN backoff on the 1 s RFC initial RTO
// ---------------------------------------------------------------------------

@("unmeasured SYN retransmits double every shift up to the 64 s cap")
unittest
{
    // RFC 6298 2.1 and 5.5: with the 1 s initial RTO the SYN clock
    // must double on every loss. The old fixed SYN list sent five
    // back-to-back 1 s retransmits first.
    RttInf ri;
    ri.t_srtt = TCPTV_RTOBASE_TICKS; // seed: unused while unmeasured
    ri.t_rttmin = TCPTV_MIN_TICKS;
    RexmtTimer tt;
    enum uint[12] want = [
            1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 64_000, 64_000,
            64_000, 64_000, 64_000
        ];
    foreach (shift; 0 .. 12)
    {
        startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, shift, 0);
        assert(tt.mode == RexmtMode.RexmtSyn);
        assert(tt.deadline == want[shift]);
    }
}

@("a measured SYN timer keeps the pinned fixed-base SYN list")
unittest
{
    // Once tf_srtt_valid is set the Lem-pinned schedule returns:
    // base * tcp_syn_backoffs[shift], so shifts 0..4 hold the base.
    RttInf ri;
    ri.t_srtt = 1_500;
    ri.t_rttvar = 200; // base = 1500 + 4 * 200 = 2300
    ri.t_rttmin = TCPTV_MIN_TICKS;
    ri.tf_srtt_valid = true;
    RexmtTimer tt;
    foreach (shift; 0 .. 5)
    {
        startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, shift, 0);
        assert(tt.deadline == 2_300);
    }
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 5, 0);
    assert(tt.deadline == 4_600);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 6, 0);
    assert(tt.deadline == 9_200);
    // Data retransmits stay exponential for the measured base too.
    startRexmtTimer(tt, ri, RexmtMode.Rexmt, 4, 0);
    assert(tt.deadline == 2_300 * 16);
}
