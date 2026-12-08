/// Five-tuple flow classifier for per-queue shard steering.
///
/// Maps each inbound Ethernet frame to one shard index before
/// SocketTable.ingest runs. Forward and reverse packets of one flow
/// always select the same shard, so every connection keeps one owner.
module netkraft.net.flow_steer;

import netkraft.net.flow_table : FlowTuple, mixFlowHash;
import netkraft.net.wire.endian : readU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_ARP, ETH_P_IP, EthHeader,
    ICMP_DEST_UNREACH, ICMP_HLEN, ICMP_TIME_EXCEEDED, IPPROTO_ICMP,
    IPPROTO_TCP, IPPROTO_UDP, IPV4_HLEN_MIN, Ipv4Header, TCP_HLEN_MIN,
    TcpHeader, UDP_HLEN, UdpHeader, parseEthHeader, parseIpv4Header,
    parseTcpHeader, parseUdpHeader;
import netkraft.net.wire.slice : PacketSlice;

@safe @nogc nothrow pure:

/// Default hash seed for five-tuple shard selection.
enum ulong DEFAULT_FLOW_STEER_SEED = 0x9E37_79B9_7F4A_7C15UL;

/// Maximum shard count supported by the steering layer.
enum ushort MAX_FLOW_SHARDS = 16;

/// Packet class assigned by the five-tuple flow classifier.
enum FlowSteerKind : ubyte
{
    malformed = 0,
    arp = 1,
    control = 2,
    flowTcp = 3,
    flowUdp = 4,
    icmpErrorFlow = 5,
}

/// Steering outcome produced by classifyFlowFrame.
struct FlowSteerResult
{
@safe @nogc nothrow pure:
    FlowSteerKind kind;
    ushort shard;
    ulong hash;
    FlowTuple tuple;

    /// Returns true when the packet maps to a steered transport flow.
    bool isFlow() const
    {
        return kind == FlowSteerKind.flowTcp
            || kind == FlowSteerKind.flowUdp
            || kind == FlowSteerKind.icmpErrorFlow;
    }

    /// Returns true when the packet is an ARP frame.
    bool isArp() const
    {
        return kind == FlowSteerKind.arp;
    }
}

/// Orders endpoints lexicographically so both flow directions match.
FlowTuple canonicalSymmetricTuple(const FlowTuple t)
{
    if (t.localIp < t.peerIp || (t.localIp == t.peerIp && t.localPort <= t.peerPort))
        return t;
    return FlowTuple(t.peerIp, t.localIp, t.peerPort, t.localPort, t.proto);
}

/// Computes a symmetric 64-bit hash over a five-tuple.
ulong symmetricFlowHash(const FlowTuple t, ulong seed = DEFAULT_FLOW_STEER_SEED)
{
    return mixFlowHash(canonicalSymmetricTuple(t), seed);
}

/// Maps a 64-bit flow hash to a shard index in [0, shardCount).
ushort shardForHash(ulong hash, ushort shardCount)
{
    if (shardCount <= 1)
        return 0;
    return cast(ushort)(hash % shardCount);
}

/// Maps a five-tuple to a shard index in [0, shardCount).
ushort shardForTuple(const FlowTuple t, ushort shardCount,
        ulong seed = DEFAULT_FLOW_STEER_SEED)
{
    if (shardCount <= 1)
        return 0;
    return shardForHash(symmetricFlowHash(t, seed), shardCount);
}

/// Classifies one Ethernet frame and selects its target shard.
FlowSteerResult classifyFlowFrame(const(ubyte)[] frame, ushort shardCount,
        ulong seed = DEFAULT_FLOW_STEER_SEED)
{
    FlowSteerResult res;
    PacketSlice ps = PacketSlice(frame);
    EthHeader eth;
    if (!parseEthHeader(ps, eth))
        return res;

    immutable ushort et = eth.etherType();
    if (et == ETH_P_ARP)
    {
        res.kind = FlowSteerKind.arp;
        return res;
    }
    if (et != ETH_P_IP)
    {
        res.kind = FlowSteerKind.control;
        return res;
    }

    Ipv4Header ip;
    if (!parseIpv4Header(ps, ip) || !ip.isValid())
        return res;

    immutable size_t ihlBytes = ip.headerLength();
    immutable size_t totalLen = ip.totalLength();
    if (totalLen < ihlBytes || frame.length < ETH_HLEN + ihlBytes)
        return res;

    if (ihlBytes > IPV4_HLEN_MIN)
    {
        if (!ps.skip(ihlBytes - IPV4_HLEN_MIN))
            return res;
    }

    if (ip.fragOffset() != 0 || ip.moreFragments())
    {
        res.kind = FlowSteerKind.control;
        return res;
    }

    immutable size_t ipPayloadLen = totalLen - ihlBytes;
    immutable size_t l4Avail = ps.remaining() < ipPayloadLen ? ps.remaining() : ipPayloadLen;
    const(ubyte)[] l4 = ps.data()[0 .. l4Avail];
    PacketSlice l4Slice = PacketSlice(l4);

    if (ip.protocol == IPPROTO_TCP)
    {
        TcpHeader th;
        if (!parseTcpHeader(l4Slice, th) || !th.isValid())
            return res;
        FlowTuple tup = FlowTuple.fromBytes(ip.dstAddr, th.dstPort(),
                ip.srcAddr, th.srcPort(), IPPROTO_TCP);
        res.kind = FlowSteerKind.flowTcp;
        res.tuple = canonicalSymmetricTuple(tup);
        res.hash = symmetricFlowHash(tup, seed);
        res.shard = shardForHash(res.hash, shardCount);
        return res;
    }

    if (ip.protocol == IPPROTO_UDP)
    {
        UdpHeader uh;
        if (!parseUdpHeader(l4Slice, uh) || !uh.isValid())
            return res;
        FlowTuple tup = FlowTuple.fromBytes(ip.dstAddr, uh.dstPort(),
                ip.srcAddr, uh.srcPort(), IPPROTO_UDP);
        res.kind = FlowSteerKind.flowUdp;
        res.tuple = canonicalSymmetricTuple(tup);
        res.hash = symmetricFlowHash(tup, seed);
        res.shard = shardForHash(res.hash, shardCount);
        return res;
    }

    if (ip.protocol == IPPROTO_ICMP)
    {
        if (l4.length >= ICMP_HLEN + IPV4_HLEN_MIN + 4
                && (l4[0] == ICMP_DEST_UNREACH || l4[0] == ICMP_TIME_EXCEEDED))
        {
            PacketSlice inner = PacketSlice(l4[ICMP_HLEN .. $]);
            Ipv4Header innerIp;
            if (parseIpv4Header(inner, innerIp) && innerIp.isValid()
                    && innerIp.fragOffset() == 0 && !innerIp.moreFragments())
            {
                immutable size_t innerIhl = innerIp.headerLength();
                if (innerIhl >= IPV4_HLEN_MIN
                        && inner.skip(innerIhl - IPV4_HLEN_MIN)
                        && (innerIp.protocol == IPPROTO_TCP || innerIp.protocol == IPPROTO_UDP)
                        && inner.remaining() >= 4)
                {
                    ushort innerSrcPort;
                    ushort innerDstPort;
                    if (readU16BE(inner.data()[0 .. 2], innerSrcPort)
                            && readU16BE(inner.data()[2 .. 4], innerDstPort))
                    {
                        FlowTuple tup = FlowTuple.fromBytes(innerIp.srcAddr, innerSrcPort,
                                innerIp.dstAddr, innerDstPort, innerIp.protocol);
                        res.kind = FlowSteerKind.icmpErrorFlow;
                        res.tuple = canonicalSymmetricTuple(tup);
                        res.hash = symmetricFlowHash(tup, seed);
                        res.shard = shardForHash(res.hash, shardCount);
                        return res;
                    }
                }
            }
        }
        res.kind = FlowSteerKind.control;
        return res;
    }

    res.kind = FlowSteerKind.control;
    return res;
}

/// Picks the first free-range ephemeral port that steers to targetShard.
/// Returns 0 when no port in [firstPort, lastPort] matches targetShard.
ushort pickSteeredEphemeralPort(const ref ubyte[4] localIp, const ref ubyte[4] peerIp,
        ushort peerPort, ubyte proto, ushort targetShard, ushort shardCount,
        ushort startPort, ushort firstPort, ushort lastPort,
        ulong seed = DEFAULT_FLOW_STEER_SEED)
{
    if (firstPort > lastPort)
        return 0;
    if (shardCount <= 1)
    {
        if (startPort >= firstPort && startPort <= lastPort)
            return startPort;
        return firstPort;
    }
    if (targetShard >= shardCount)
        return 0;

    immutable uint span = cast(uint)(lastPort - firstPort) + 1U;
    ushort cur = (startPort >= firstPort && startPort <= lastPort) ? startPort : firstPort;
    foreach (_; 0 .. span)
    {
        FlowTuple tup = FlowTuple.fromBytes(localIp, cur, peerIp, peerPort, proto);
        if (shardForTuple(tup, shardCount, seed) == targetShard)
            return cur;
        cur = cur == lastPort ? firstPort : cast(ushort)(cur + 1);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

private size_t buildTestTcpFrame(const ref ubyte[4] srcIp, ushort sport,
        const ref ubyte[4] dstIp, ushort dport, ubyte[] outBuf)
{
    import netkraft.net.wire.headers : TCP_SYN, writeEthHeader, writeIpv4Header, writeTcpHeader;
    import netkraft.net.wire.slice : MutPacketSlice;

    immutable size_t ipTotal = IPV4_HLEN_MIN + TCP_HLEN_MIN;
    immutable size_t total = ETH_HLEN + ipTotal;
    if (outBuf.length < total)
        return 0;

    EthHeader eth;
    eth.dstMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    eth.srcMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    eth.etherType(ETH_P_IP);
    auto es = MutPacketSlice(outBuf[0 .. ETH_HLEN]);
    if (!writeEthHeader(es, eth))
        return 0;

    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.totalLength(cast(ushort) ipTotal);
    ip.ttl = 64;
    ip.protocol = IPPROTO_TCP;
    ip.srcAddr = srcIp;
    ip.dstAddr = dstIp;
    auto is_ = MutPacketSlice(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    if (!writeIpv4Header(is_, ip))
        return 0;

    TcpHeader th;
    th.srcPort(sport);
    th.dstPort(dport);
    th.setDataOffset(5);
    th.flags = TCP_SYN;
    auto ts = MutPacketSlice(outBuf[ETH_HLEN + IPV4_HLEN_MIN .. total]);
    if (!writeTcpHeader(ts, th))
        return 0;
    return total;
}

private size_t buildTestUdpFrame(const ref ubyte[4] srcIp, ushort sport,
        const ref ubyte[4] dstIp, ushort dport, ubyte[] outBuf)
{
    import netkraft.net.wire.headers : writeEthHeader, writeIpv4Header, writeUdpHeader;
    import netkraft.net.wire.slice : MutPacketSlice;

    immutable size_t ipTotal = IPV4_HLEN_MIN + UDP_HLEN;
    immutable size_t total = ETH_HLEN + ipTotal;
    if (outBuf.length < total)
        return 0;

    EthHeader eth;
    eth.dstMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    eth.srcMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    eth.etherType(ETH_P_IP);
    auto es = MutPacketSlice(outBuf[0 .. ETH_HLEN]);
    if (!writeEthHeader(es, eth))
        return 0;

    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.totalLength(cast(ushort) ipTotal);
    ip.ttl = 64;
    ip.protocol = IPPROTO_UDP;
    ip.srcAddr = srcIp;
    ip.dstAddr = dstIp;
    auto is_ = MutPacketSlice(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    if (!writeIpv4Header(is_, ip))
        return 0;

    UdpHeader uh;
    uh.srcPort(sport);
    uh.dstPort(dport);
    uh.length(cast(ushort) UDP_HLEN);
    auto us = MutPacketSlice(outBuf[ETH_HLEN + IPV4_HLEN_MIN .. total]);
    if (!writeUdpHeader(us, uh))
        return 0;
    return total;
}

@("symmetric five-tuple hash is deterministic and direction-invariant")
unittest
{
    static immutable ubyte[4] ipA = [10, 0, 2, 15];
    static immutable ubyte[4] ipB = [10, 0, 2, 2];

    auto fwd = FlowTuple.fromBytes(ipA, 80, ipB, 41000, IPPROTO_TCP);
    auto rev = FlowTuple.fromBytes(ipB, 41000, ipA, 80, IPPROTO_TCP);
    assert(canonicalSymmetricTuple(fwd) == canonicalSymmetricTuple(rev));
    assert(symmetricFlowHash(fwd) == symmetricFlowHash(rev));

    foreach (ushort n; [1, 2, 4, 8, 16])
    {
        assert(shardForTuple(fwd, n) == shardForTuple(rev, n));
        assert(shardForTuple(fwd, n) < n);
    }
    assert(shardForTuple(fwd, 1) == 0);
    assert(shardForTuple(fwd, 0) == 0);

    // Same addresses and ports with UDP must produce a distinct hash.
    auto udpTup = FlowTuple.fromBytes(ipA, 80, ipB, 41000, IPPROTO_UDP);
    assert(symmetricFlowHash(udpTup) != symmetricFlowHash(fwd));
}

@("classifyFlowFrame steers TCP, UDP, ICMP errors, ARP, and malformed frames")
unittest
{
    import netkraft.net.wire.endian : writeU16BE;
    import netkraft.net.wire.headers : writeEthHeader, writeIpv4Header;
    import netkraft.net.wire.slice : MutPacketSlice;

    static immutable ubyte[4] guest = [10, 0, 2, 15];
    static immutable ubyte[4] peer = [10, 0, 2, 2];

    ubyte[128] fwdBuf;
    ubyte[128] revBuf;
    immutable size_t fwdLen = buildTestTcpFrame(peer, 50123, guest, 7, fwdBuf[]);
    immutable size_t revLen = buildTestTcpFrame(guest, 7, peer, 50123, revBuf[]);
    assert(fwdLen > 0 && revLen > 0);

    FlowSteerResult rFwd = classifyFlowFrame(fwdBuf[0 .. fwdLen], 4);
    FlowSteerResult rFwd2 = classifyFlowFrame(fwdBuf[0 .. fwdLen], 4);
    FlowSteerResult rRev = classifyFlowFrame(revBuf[0 .. revLen], 4);
    assert(rFwd.kind == FlowSteerKind.flowTcp && rFwd.isFlow());
    assert(rFwd.shard == rFwd2.shard && rFwd.hash == rFwd2.hash);
    assert(rFwd.shard == rRev.shard && rFwd.tuple == rRev.tuple);
    assert(classifyFlowFrame(fwdBuf[0 .. fwdLen], 1).shard == 0);

    // UDP frame steers and matches reverse direction.
    ubyte[128] udpFwd;
    ubyte[128] udpRev;
    immutable size_t uFwdLen = buildTestUdpFrame(peer, 50123, guest, 7, udpFwd[]);
    immutable size_t uRevLen = buildTestUdpFrame(guest, 7, peer, 50123, udpRev[]);
    FlowSteerResult u1 = classifyFlowFrame(udpFwd[0 .. uFwdLen], 4);
    FlowSteerResult u2 = classifyFlowFrame(udpRev[0 .. uRevLen], 4);
    assert(u1.kind == FlowSteerKind.flowUdp && u1.isFlow());
    assert(u1.shard == u2.shard && u1.hash == u2.hash);

    // ICMP Destination Unreachable carrying original UDP packet steers to same shard.
    ubyte[128] icmpBuf;
    immutable size_t outerIpLen = IPV4_HLEN_MIN + ICMP_HLEN + IPV4_HLEN_MIN + UDP_HLEN;
    EthHeader eth;
    eth.dstMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    eth.srcMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    eth.etherType(ETH_P_IP);
    auto es = MutPacketSlice(icmpBuf[0 .. ETH_HLEN]);
    assert(writeEthHeader(es, eth));
    Ipv4Header outerIp;
    outerIp.setVersionIhl(4, 5);
    outerIp.totalLength(cast(ushort) outerIpLen);
    outerIp.ttl = 64;
    outerIp.protocol = IPPROTO_ICMP;
    outerIp.srcAddr = peer;
    outerIp.dstAddr = guest;
    auto is_ = MutPacketSlice(icmpBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    assert(writeIpv4Header(is_, outerIp));
    immutable size_t icmpOff = ETH_HLEN + IPV4_HLEN_MIN;
    icmpBuf[icmpOff .. icmpOff + ICMP_HLEN] = 0;
    icmpBuf[icmpOff] = ICMP_DEST_UNREACH;
    icmpBuf[icmpOff + 1] = 3;
    immutable size_t innerOff = icmpOff + ICMP_HLEN;
    icmpBuf[innerOff .. innerOff + IPV4_HLEN_MIN + UDP_HLEN] =
        udpFwd[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN];
    FlowSteerResult icmpRes = classifyFlowFrame(icmpBuf[0 .. ETH_HLEN + outerIpLen], 4);
    assert(icmpRes.kind == FlowSteerKind.icmpErrorFlow && icmpRes.isFlow());
    assert(icmpRes.shard == u1.shard && icmpRes.hash == u1.hash);

    // ARP frame routes to shard 0 with isArp.
    ubyte[42] arpBuf;
    EthHeader arpEth = eth;
    arpEth.etherType(ETH_P_ARP);
    auto aes = MutPacketSlice(arpBuf[0 .. ETH_HLEN]);
    assert(writeEthHeader(aes, arpEth));
    FlowSteerResult arpRes = classifyFlowFrame(arpBuf[], 4);
    assert(arpRes.isArp() && !arpRes.isFlow() && arpRes.shard == 0);

    // Truncated / malformed frames return malformed on shard 0.
    assert(classifyFlowFrame(arpBuf[0 .. 4], 4).kind == FlowSteerKind.malformed);
    assert(classifyFlowFrame(fwdBuf[0 .. ETH_HLEN + 10], 4).kind == FlowSteerKind.malformed);

    // Fragmented IPv4 returns control on shard 0.
    ubyte[128] fragBuf = fwdBuf;
    writeU16BE(fragBuf[ETH_HLEN + 6 .. ETH_HLEN + 8], 1); // non-zero frag offset
    FlowSteerResult fragRes = classifyFlowFrame(fragBuf[0 .. fwdLen], 4);
    assert(fragRes.kind == FlowSteerKind.control && !fragRes.isFlow() && fragRes.shard == 0);
}

@("flow steering distributes across shards and selects steered ephemeral ports")
unittest
{
    static immutable ubyte[4] localIp = [10, 0, 2, 15];
    static immutable ubyte[4] peerIp = [10, 0, 2, 2];

    foreach (ushort n; [2, 4, 8, 16])
    {
        uint[MAX_FLOW_SHARDS] hits;
        foreach (ushort i; 0 .. 256)
        {
            auto tup = FlowTuple.fromBytes(localIp, 80, peerIp, cast(ushort)(10000 + i), IPPROTO_TCP);
            immutable ushort s = shardForTuple(tup, n);
            assert(s < n);
            hits[s] += 1;
        }
        foreach (ushort q; 0 .. n)
            assert(hits[q] > 0);
    }

    // Ephemeral port steering lands on each requested shard.
    foreach (ushort target; 0 .. 4)
    {
        ushort p = pickSteeredEphemeralPort(localIp, peerIp, 80, IPPROTO_TCP,
                target, 4, 49152, 49152, 65535);
        assert(p >= 49152);
        auto tup = FlowTuple.fromBytes(localIp, p, peerIp, 80, IPPROTO_TCP);
        assert(shardForTuple(tup, 4) == target);
    }
    assert(pickSteeredEphemeralPort(localIp, peerIp, 80, IPPROTO_TCP,
            0, 1, 49152, 49152, 65535) == 49152);
    assert(pickSteeredEphemeralPort(localIp, peerIp, 80, IPPROTO_TCP,
            4, 4, 49152, 49152, 65535) == 0);
}
