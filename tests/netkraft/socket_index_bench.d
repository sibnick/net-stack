/// O(1) socket index, freelist, TIME_WAIT, and timer bitset benchmarks (ticket a414ba7656).
///
/// Exercises a 1024-socket profile in BSS with zero heap allocation
/// (`@safe @nogc nothrow`) and checks O(1) hash probe bounds.
module netkraft.socket_index_bench;

import netkraft.meta.config : SocketLimits;
import netkraft.net.flow_table : FlowHashMap, FlowTuple, nextPow2AtLeast;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp.endpoint : TcpEndpointT;
import netkraft.net.tcp.tcb : TCPTV_2MSL_TICKS;
import netkraft.net.udp.endpoint : UdpEndpointT;
import netkraft.net.wire.checksum : internetChecksum, tcpChecksum;
import netkraft.net.wire.endian : writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPPROTO_TCP, IPV4_HLEN_MIN,
    Ipv4Header, TCP_ACK, TCP_FIN, TCP_HLEN_MIN, TCP_PSH, TCP_RST, TCP_SYN,
    TcpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader;
import netkraft.net.wire.slice : MutPacketSlice;
import netkraft.posix.socket;

@safe @nogc nothrow:

enum SocketLimits Bench1024Limits = SocketLimits(16, 1024, 64, 256, 256, 2048);

private struct Bench1024Env
{
@safe @nogc nothrow:
    Ipv4Stack stack;
    UdpEndpointT!Bench1024Limits udp;
    TcpEndpointT!Bench1024Limits tcp;
    SocketTableT!Bench1024Limits tbl;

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
        stack.arp.update(localIp, localMac, 1);
        stack.arp.update(peerIp, localMac, 1);
        return tbl.link(&stack, &udp, &tcp);
    }
}

private size_t buildBenchTcpFrame(const ref ubyte[6] mac, const ref ubyte[4] srcIp,
        const ref ubyte[4] dstIp, ushort sport, ushort dport, uint seq, uint ack,
        ubyte flags, ushort win, const(ubyte)[] payload, ubyte[] outBuf)
{
    immutable size_t ipTotal = IPV4_HLEN_MIN + TCP_HLEN_MIN + payload.length;
    immutable size_t frameLen = ETH_HLEN + ipTotal;
    if (outBuf.length < frameLen)
        return 0;

    EthHeader eh;
    eh.dstMac = mac;
    eh.srcMac = mac;
    eh.etherType(ETH_P_IP);
    auto es = MutPacketSlice(outBuf[0 .. ETH_HLEN]);
    if (!writeEthHeader(es, eh))
        return 0;

    Ipv4Header ih;
    ih.setVersionIhl(4, 5);
    ih.dscpEcn = 0;
    ih.totalLength(cast(ushort) ipTotal);
    ih.identification(1);
    ih.setFlagsFragOffset(0, 0);
    ih.ttl = 64;
    ih.protocol = IPPROTO_TCP;
    ih.checksum(0);
    ih.srcAddr = srcIp;
    ih.dstAddr = dstIp;
    auto is_ = MutPacketSlice(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    if (!writeIpv4Header(is_, ih))
        return 0;
    ushort ipSum = internetChecksum(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    writeU16BE(outBuf[ETH_HLEN + 10 .. ETH_HLEN + 12], ipSum);

    immutable size_t tcpOff = ETH_HLEN + IPV4_HLEN_MIN;
    TcpHeader th;
    th.srcPort(sport);
    th.dstPort(dport);
    th.seqNum(seq);
    th.ackNum(ack);
    th.setDataOffset(5);
    th.flags = flags;
    th.window(win);
    th.checksum(0);
    th.urgentPtr(0);
    auto ts = MutPacketSlice(outBuf[tcpOff .. tcpOff + TCP_HLEN_MIN]);
    if (!writeTcpHeader(ts, th))
        return 0;
    if (payload.length > 0)
        outBuf[tcpOff + TCP_HLEN_MIN .. frameLen] = payload[];

    ushort tcpSum = tcpChecksum(srcIp, dstIp, outBuf[tcpOff .. frameLen]);
    writeU16BE(outBuf[tcpOff + 16 .. tcpOff + 18], tcpSum);
    return frameLen;
}

private void decodeBenchTcp(const(ubyte)[] frame, out uint seq, out uint ack, out ubyte flags)
{
    immutable size_t tcpOff = ETH_HLEN + IPV4_HLEN_MIN;
    seq = (cast(uint) frame[tcpOff + 4] << 24) | (
            cast(uint) frame[tcpOff + 5] << 16) | (cast(uint) frame[tcpOff + 6] << 8)
        | frame[tcpOff + 7];
    ack = (cast(uint) frame[tcpOff + 8] << 24) | (
            cast(uint) frame[tcpOff + 9] << 16) | (
            cast(uint) frame[tcpOff + 10] << 8) | frame[tcpOff + 11];
    flags = frame[tcpOff + 13];
}

@("O(1) FlowHashMap keeps average probes below 2.0 at 1024 entries")
unittest
{
    static FlowHashMap!(int, nextPow2AtLeast(1024 * 2)) map;
    map.clear();

    foreach (i; 0 .. 1024)
    {
        auto k = FlowTuple(0x0A00_020Fu, 0x0A00_0202u, 80, cast(ushort)(10_000 + i), IPPROTO_TCP);
        assert(map.insert(k, i));
    }
    assert(map.length() == 1024);

    size_t totalProbes = 0;
    size_t maxProbes = 0;
    foreach (i; 0 .. 1024)
    {
        auto k = FlowTuple(0x0A00_020Fu, 0x0A00_0202u, 80, cast(ushort)(10_000 + i), IPPROTO_TCP);
        int v;
        size_t probes;
        assert(map.lookupWithProbes(k, v, probes) && v == i);
        totalProbes += probes;
        if (probes > maxProbes)
            maxProbes = probes;
    }
    // Load factor 0.5: average probe length is ~1.5 (must stay strictly < 2.0).
    assert(totalProbes < 1024 * 2);
    assert(maxProbes < 32);
}

@(
        "SocketTableT!Bench1024Limits: 1024 sockets, O(1) lookup, freelist reuse, 2048 TIME_WAIT, timer bitset")
unittest
{
    static Bench1024Env e;
    assert(e.setup());

    // 1. Open 1 listener + establish 1023 concurrent TCP connections (1024 slots full).
    int srv = e.tbl.socket(SocketType.stream);
    assert(srv == e.tbl.FD_TCP_BASE);
    assert(e.tbl.bind(srv, e.localIp, 8080) == SocketError.ok);
    assert(e.tbl.listen(srv, 64) == SocketError.ok);

    static int[1023] children;
    static uint[1023] childIss;
    ubyte[256] f, r;

    foreach (i; 0 .. 1023)
    {
        immutable ushort sport = cast(ushort)(20_000 + i);
        size_t fn = buildBenchTcpFrame(e.localMac, e.peerIp, e.localIp, sport,
                8080, 1000, 0, TCP_SYN, 4096, null, f[]);
        size_t rn = e.tbl.ingest(f[0 .. fn], 10 + i, r[]);
        assert(rn > 0);
        uint qseq, qack;
        ubyte qfl;
        decodeBenchTcp(r[0 .. rn], qseq, qack, qfl);
        assert(qfl == (TCP_SYN | TCP_ACK) && qack == 1001);
        childIss[i] = qseq;

        fn = buildBenchTcpFrame(e.localMac, e.peerIp, e.localIp, sport, 8080,
                1001, qseq + 1, TCP_ACK, 4096, null, f[]);
        assert(e.tbl.ingest(f[0 .. fn], 20 + i, r[]) == 0);

        int cfd;
        ubyte[4] pip;
        ushort pport;
        assert(e.tbl.accept(srv, cfd, pip, pport) == SocketError.ok);
        assert(pport == sport);
        children[i] = cfd;
    }

    assert(e.tbl.activeRingsCount() == 1023);
    assert(e.tbl.socket(SocketType.stream) == -1); // all 1024 TCP slots in use

    // 2. Drive 10,000 O(1) 4-tuple lookups across first, middle, and last
    // slots. RFC 1122 delayed ACK alternates per child (ticket 85f7fd8cdb):
    // the first segment defers, the second is acknowledged whole, and the
    // count resets for the next pair.
    static immutable ubyte[1] PING = [0x41];
    size_t[3] sampleIdx = [0, 511, 1022];
    uint[3] peerSeq = [1001, 1001, 1001];
    foreach (round; 0 .. 3334)
    {
        foreach (sPos, cIdx; sampleIdx)
        {
            immutable ushort sport = cast(ushort)(20_000 + cIdx);
            size_t fn = buildBenchTcpFrame(e.localMac, e.peerIp, e.localIp,
                    sport, 8080, peerSeq[sPos], childIss[cIdx] + 1,
                    TCP_PSH | TCP_ACK, 4096, PING[], f[]);
            size_t rn = e.tbl.ingest(f[0 .. fn], 5000 + round, r[]);
            if (round % 2 == 0)
                assert(rn == 0 && e.tbl.pendingAckOf(children[cIdx]));
            else
                assert(rn > 0 && !e.tbl.pendingAckOf(children[cIdx]));
            peerSeq[sPos] += 1;
            ubyte[8] rxB;
            size_t got;
            assert(e.tbl.recv(children[cIdx], rxB[], got) == SocketError.ok && got == 1);
        }
    }

    // 3. Close and reopen slots via O(1) freelist reuse, then drain into TIME_WAIT.
    size_t txLen;
    assert(e.tbl.close(children[0], 10_000, f[], txLen) == SocketError.ok);
    // Complete passive close on slot 0 to free descriptor immediately into TIME_WAIT.
    size_t fn0 = buildBenchTcpFrame(e.localMac, e.peerIp, e.localIp, 20_000,
            8080, peerSeq[0], childIss[0] + 2, TCP_FIN | TCP_ACK, 4096, null, f[]);
    assert(e.tbl.ingest(f[0 .. fn0], 10_001, r[]) > 0);
    assert(e.tbl.timeWaitCount() == 1);

    int reused = e.tbl.socket(SocketType.stream);
    assert(reused == children[0]);
    assert(e.tbl.close(reused, 10_002, f[], txLen) == SocketError.ok);

    // 4. Fill remaining 1022 slots through TIME_WAIT + 1026 more connections to exercise 2048 TIME_WAIT eviction.
    foreach (i; 1 .. 1023)
    {
        immutable ushort sport = cast(ushort)(20_000 + i);
        assert(e.tbl.close(children[i], 10_100 + i, f[], txLen) == SocketError.ok);
        immutable uint pseq = (i == 511) ? peerSeq[1] : (i == 1022 ? peerSeq[2] : 1001u);
        size_t fn = buildBenchTcpFrame(e.localMac, e.peerIp, e.localIp, sport,
                8080, pseq, childIss[i] + 2, TCP_FIN | TCP_ACK, 4096, null, f[]);
        assert(e.tbl.ingest(f[0 .. fn], 10_101 + i, r[]) > 0);
    }
    assert(e.tbl.timeWaitCount() == 1023);
    assert(e.tbl.activeRingsCount() == 0);

    // Add 1026 more TIME_WAIT connections (total 2049 > 2048 cap -> oldest evicted).
    foreach (k; 0 .. 1026)
    {
        immutable ushort sport = cast(ushort)(30_000 + k);
        size_t fn = buildBenchTcpFrame(e.localMac, e.peerIp, e.localIp, sport,
                8080, 1000, 0, TCP_SYN, 4096, null, f[]);
        size_t rn = e.tbl.ingest(f[0 .. fn], 20_000 + k, r[]);
        assert(rn > 0);
        uint qseq, qack;
        ubyte qfl;
        decodeBenchTcp(r[0 .. rn], qseq, qack, qfl);
        fn = buildBenchTcpFrame(e.localMac, e.peerIp, e.localIp, sport, 8080,
                1001, qseq + 1, TCP_ACK, 4096, null, f[]);
        assert(e.tbl.ingest(f[0 .. fn], 20_001 + k, r[]) == 0);
        int cfd;
        ubyte[4] pip;
        ushort pport;
        assert(e.tbl.accept(srv, cfd, pip, pport) == SocketError.ok);
        assert(e.tbl.close(cfd, 20_002 + k, f[], txLen) == SocketError.ok);
        fn = buildBenchTcpFrame(e.localMac, e.peerIp, e.localIp, sport, 8080,
                1001, qseq + 2, TCP_FIN | TCP_ACK, 4096, null, f[]);
        assert(e.tbl.ingest(f[0 .. fn], 20_003 + k, r[]) > 0);
    }
    assert(e.tbl.timeWaitCount() == 2048);

    // Oldest entry (sport 20000) was evicted, so FIN gets RST; newest (31025) stays in TIME_WAIT and re-ACKs.
    size_t fnOld = buildBenchTcpFrame(e.localMac, e.peerIp, e.localIp, 20_000,
            8080, peerSeq[0], childIss[0] + 2, TCP_FIN | TCP_ACK, 4096, null, f[]);
    size_t rnOld = e.tbl.ingest(f[0 .. fnOld], 25_000, r[]);
    assert(rnOld > 0);
    uint oseq, oack;
    ubyte ofl;
    decodeBenchTcp(r[0 .. rnOld], oseq, oack, ofl);
    assert((ofl & TCP_RST) != 0);

    size_t fnNew = buildBenchTcpFrame(e.localMac, e.peerIp, e.localIp, 31_025,
            8080, 1001, 0, TCP_FIN | TCP_ACK, 4096, null, f[]);
    size_t rnNew = e.tbl.ingest(f[0 .. fnNew], 25_001, r[]);
    assert(rnNew > 0);
    decodeBenchTcp(r[0 .. rnNew], oseq, oack, ofl);
    assert(ofl == TCP_ACK);

    // Expire all 2048 TIME_WAIT entries at once.
    assert(e.tbl.tickTimers(25_001 + TCPTV_2MSL_TICKS, f[], txLen) == 0);
    assert(e.tbl.timeWaitCount() == 0);
    assert(e.tbl.activeTimersCount() == 0);

    // 5. Active timer bitset: arm one timer on the very last slot (index 1023) while 1022 slots stay idle.
    static int[1023] poolFds;
    foreach (i; 0 .. 1023)
    {
        poolFds[i] = e.tbl.socket(SocketType.stream);
        assert(poolFds[i] >= 0);
    }
    int lastFd = poolFds[1022];
    assert(e.tbl.connect(lastFd, e.peerIp, 9000, 100_000, f[], txLen) == SocketError.wouldBlock);
    assert(e.tbl.activeTimersCount() == 1);

    // Not due yet: bitset skips 1023 idle slots and checks only slot 1023.
    assert(e.tbl.tickTimers(100_999, f[], txLen) == 0);
    // Due at 101_000: fires SYN retransmit on slot 1023 (connect at
    // 100_000 plus the RFC 6298 initial RTO, ticket 8da92f8137).
    assert(e.tbl.tickTimers(101_000, f[], txLen) == 1 && txLen > 0);

    assert(e.tbl.close(lastFd, 101_001, f[], txLen) == SocketError.ok);
    assert(e.tbl.activeTimersCount() == 0);
}
