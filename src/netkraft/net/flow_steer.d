/// Five-tuple flow classifier for per-queue shard steering.
///
/// Maps each inbound Ethernet frame to one shard index before
/// SocketTable.ingest runs. Forward and reverse packets of one flow
/// always select the same shard, so every connection keeps one owner.
module netkraft.net.flow_steer;

import netkraft.net.flow_table : FlowTuple, mixFlowHash;
import netkraft.net.wire.endian : readU16BE, writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, EthHeader,
    ICMP_DEST_UNREACH, ICMP_HLEN, ICMP_TIME_EXCEEDED, IPPROTO_ICMP,
    IPPROTO_TCP, IPPROTO_UDP, IPV4_HLEN_MIN, Ipv4Header, TCP_HLEN_MIN,
    TcpHeader, UDP_HLEN, UdpHeader, parseEthHeader, parseIpv4Header,
    parseTcpHeader, parseUdpHeader;
import netkraft.net.wire.ipv6 : ICMPV6_DEST_UNREACH, ICMPV6_HLEN,
    ICMPV6_PACKET_TOO_BIG, ICMPV6_PARAM_PROBLEM, ICMPV6_TIME_EXCEEDED,
    IPPROTO_DSTOPTS, IPPROTO_HOPOPTS, IPPROTO_ICMPV6, IPPROTO_ROUTING,
    IPV6_HLEN, IPV6_MAX_EXT_HEADERS, Ipv6Header, parseIpv6Header;
import netkraft.net.wire.slice : PacketSlice;

@safe @nogc nothrow pure:

/// Default hash seed for five-tuple shard selection.
/// Production boots should override FlowSteerConfig.seed with CSPRNG entropy.
enum ulong DEFAULT_FLOW_STEER_SEED = 0x9E37_79B9_7F4A_7C15UL;

/// Maximum shard count supported by the steering layer.
enum ushort MAX_FLOW_SHARDS = 16;

/// Toeplitz RSS key length in bytes (standard 40-byte NDIS / DPDK / ENA key).
enum size_t RSS_KEY_LEN = 40;

/// Maximum RSS indirection table (RETA) entries supported.
enum size_t RSS_RETA_MAX = 128;

/// Standard asymmetric Microsoft/DPDK/ENA 40-byte RSS Toeplitz key.
static immutable ubyte[RSS_KEY_LEN] DEFAULT_RSS_KEY = [
    0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2,
    0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
    0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4,
    0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
    0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
];

/// Symmetric 40-byte Toeplitz key giving identical hashes for both directions.
static immutable ubyte[RSS_KEY_LEN] SYMMETRIC_RSS_KEY = [
    0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a,
    0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a,
    0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a,
    0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a,
    0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a,
];

/// Steering mode controlling how packet hashes and hardware queues align.
enum FlowSteerMode : ubyte
{
    softwareMix = 0,
    toeplitzRss = 1,
    hardwareRss = 2,
}

/// Steering policy and RSS indirection table configuration for a shard set.
struct FlowSteerConfig
{
@safe @nogc nothrow pure:
    FlowSteerMode mode = FlowSteerMode.softwareMix;
    ulong seed = DEFAULT_FLOW_STEER_SEED;
    ubyte[RSS_KEY_LEN] rssKey = SYMMETRIC_RSS_KEY;
    ushort[RSS_RETA_MAX] reta;
    ushort retaSize = 0;

    /// Returns the default software symmetric hash configuration.
    static FlowSteerConfig defaultSoftware(ulong hashSeed = DEFAULT_FLOW_STEER_SEED)
    {
        FlowSteerConfig cfg;
        cfg.mode = FlowSteerMode.softwareMix;
        cfg.seed = hashSeed;
        return cfg;
    }

    /// Returns a Toeplitz RSS configuration with round-robin RETA entries.
    static FlowSteerConfig toeplitz(ushort shardCount,
            const ref ubyte[RSS_KEY_LEN] key = SYMMETRIC_RSS_KEY,
            ushort retaLen = RSS_RETA_MAX)
    {
        FlowSteerConfig cfg;
        cfg.mode = FlowSteerMode.toeplitzRss;
        cfg.rssKey = key;
        if (shardCount > 0 && retaLen > 0 && retaLen <= RSS_RETA_MAX
                && (retaLen & (retaLen - 1)) == 0)
        {
            cfg.retaSize = retaLen;
            foreach (i; 0 .. retaLen)
                cfg.reta[i] = cast(ushort)(i % shardCount);
        }
        return cfg;
    }

    /// Returns a mode that trusts NIC hardware RSS queue steering directly.
    static FlowSteerConfig hardwareTrust()
    {
        FlowSteerConfig cfg;
        cfg.mode = FlowSteerMode.hardwareRss;
        return cfg;
    }
}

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
    if (t.isIpv6)
    {
        int cmp = 0;
        foreach (i; 0 .. 16)
        {
            if (t.localIp6[i] < t.peerIp6[i])
            {
                cmp = -1;
                break;
            }
            if (t.localIp6[i] > t.peerIp6[i])
            {
                cmp = 1;
                break;
            }
        }
        if (cmp < 0 || (cmp == 0 && t.localPort <= t.peerPort))
            return t;
        return FlowTuple.fromV6Bytes(t.peerIp6, t.peerPort, t.localIp6, t.localPort, t.proto);
    }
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

/// Computes the standard 32-bit MSB-first NDIS Toeplitz hash over input bytes.
uint toeplitzHash(const(ubyte)[] input, const ref ubyte[RSS_KEY_LEN] key)
{
    uint result = 0;
    uint keyWord = (cast(uint) key[0] << 24)
        | (cast(uint) key[1] << 16)
        | (cast(uint) key[2] << 8)
        | cast(uint) key[3];
    size_t keyByte = 4;

    foreach (b; input)
    {
        foreach_reverse (bit; 0 .. 8)
        {
            if (((b >> bit) & 1) != 0)
                result ^= keyWord;
            immutable ubyte nextBit = keyByte < key.length
                ? cast(ubyte)((key[keyByte] >> bit) & 1) : 0;
            keyWord = (keyWord << 1) | nextBit;
        }
        if (keyByte < key.length)
            keyByte += 1;
    }
    return result;
}

/// Computes a 32-bit Toeplitz RSS hash over big-endian IPv4 addresses and ports.
uint toeplitzHashIpv4L4(const ref ubyte[4] srcIp, const ref ubyte[4] dstIp,
        ushort srcPort, ushort dstPort,
        const ref ubyte[RSS_KEY_LEN] key = SYMMETRIC_RSS_KEY)
{
    ubyte[12] input;
    input[0 .. 4] = srcIp[];
    input[4 .. 8] = dstIp[];
    writeU16BE(input[8 .. 10], srcPort);
    writeU16BE(input[10 .. 12], dstPort);
    return toeplitzHash(input[], key);
}

/// Computes a 32-bit Toeplitz RSS hash over big-endian IPv6 addresses and ports
/// (36-byte NDIS/DPDK/ENA RSS input: 16B src + 16B dst + 2B sport + 2B dport).
uint toeplitzHashIpv6L4(const ref ubyte[16] srcIp, const ref ubyte[16] dstIp,
        ushort srcPort, ushort dstPort,
        const ref ubyte[RSS_KEY_LEN] key = SYMMETRIC_RSS_KEY)
{
    ubyte[36] input;
    input[0 .. 16] = srcIp[];
    input[16 .. 32] = dstIp[];
    writeU16BE(input[32 .. 34], srcPort);
    writeU16BE(input[34 .. 36], dstPort);
    return toeplitzHash(input[], key);
}

/// Maps a 64-bit flow hash to a shard index using RETA when configured.
ushort shardForHashWithConfig(ulong hash, ushort shardCount,
        const ref FlowSteerConfig cfg)
{
    if (shardCount <= 1)
        return 0;
    if (cfg.retaSize > 0 && cfg.retaSize <= RSS_RETA_MAX
            && (cfg.retaSize & (cfg.retaSize - 1)) == 0)
    {
        immutable size_t idx = cast(size_t) hash & (cfg.retaSize - 1);
        return cast(ushort)(cfg.reta[idx] % shardCount);
    }
    return cast(ushort)(hash % shardCount);
}

/// Maps a directional packet five-tuple to its target shard under cfg.
ushort shardForDirectionalFlow(const ref ubyte[4] srcIp, ushort srcPort,
        const ref ubyte[4] dstIp, ushort dstPort, ubyte proto,
        ushort shardCount, const ref FlowSteerConfig cfg)
{
    if (shardCount <= 1 || cfg.mode == FlowSteerMode.hardwareRss)
        return 0;
    if (cfg.mode == FlowSteerMode.toeplitzRss)
    {
        immutable uint h = toeplitzHashIpv4L4(srcIp, dstIp, srcPort, dstPort, cfg.rssKey);
        return shardForHashWithConfig(h, shardCount, cfg);
    }
    FlowTuple tup = FlowTuple.fromBytes(dstIp, dstPort, srcIp, srcPort, proto);
    return shardForTuple(tup, shardCount, cfg.seed);
}

/// Classifies one Ethernet frame and selects its target shard with cfg.
FlowSteerResult classifyFlowFrameWithConfig(const(ubyte)[] frame, ushort shardCount,
        const ref FlowSteerConfig cfg)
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
    if (et == ETH_P_IPV6)
        return classifyIpv6FlowFrame(ps, frame.length, shardCount, cfg);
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
        if (cfg.mode == FlowSteerMode.toeplitzRss)
        {
            res.hash = toeplitzHashIpv4L4(ip.srcAddr, ip.dstAddr,
                    th.srcPort(), th.dstPort(), cfg.rssKey);
            res.shard = shardForHashWithConfig(res.hash, shardCount, cfg);
        }
        else if (cfg.mode == FlowSteerMode.hardwareRss)
        {
            res.hash = 0;
            res.shard = 0;
        }
        else
        {
            res.hash = symmetricFlowHash(tup, cfg.seed);
            res.shard = shardForHash(res.hash, shardCount);
        }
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
        if (cfg.mode == FlowSteerMode.toeplitzRss)
        {
            res.hash = toeplitzHashIpv4L4(ip.srcAddr, ip.dstAddr,
                    uh.srcPort(), uh.dstPort(), cfg.rssKey);
            res.shard = shardForHashWithConfig(res.hash, shardCount, cfg);
        }
        else if (cfg.mode == FlowSteerMode.hardwareRss)
        {
            res.hash = 0;
            res.shard = 0;
        }
        else
        {
            res.hash = symmetricFlowHash(tup, cfg.seed);
            res.shard = shardForHash(res.hash, shardCount);
        }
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
                        if (cfg.mode == FlowSteerMode.toeplitzRss)
                        {
                            res.hash = toeplitzHashIpv4L4(innerIp.dstAddr, innerIp.srcAddr,
                                    innerDstPort, innerSrcPort, cfg.rssKey);
                            res.shard = shardForHashWithConfig(res.hash, shardCount, cfg);
                        }
                        else if (cfg.mode == FlowSteerMode.hardwareRss)
                        {
                            res.hash = 0;
                            res.shard = 0;
                        }
                        else
                        {
                            res.hash = symmetricFlowHash(tup, cfg.seed);
                            res.shard = shardForHash(res.hash, shardCount);
                        }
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

/// Classifies one Ethernet frame and selects its target shard.
FlowSteerResult classifyFlowFrame(const(ubyte)[] frame, ushort shardCount,
        ulong seed = DEFAULT_FLOW_STEER_SEED)
{
    FlowSteerConfig cfg = FlowSteerConfig.defaultSoftware(seed);
    return classifyFlowFrameWithConfig(frame, shardCount, cfg);
}

/// Picks the first ephemeral port whose inbound reply steers to targetShard.
/// Returns 0 when no port in [firstPort, lastPort] matches targetShard.
ushort pickSteeredEphemeralPortWithConfig(const ref ubyte[4] localIp,
        const ref ubyte[4] peerIp, ushort peerPort, ubyte proto,
        ushort targetShard, ushort shardCount, ushort startPort,
        ushort firstPort, ushort lastPort, const ref FlowSteerConfig cfg)
{
    if (firstPort > lastPort)
        return 0;
    if (shardCount <= 1 || cfg.mode == FlowSteerMode.hardwareRss)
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
        if (shardForDirectionalFlow(peerIp, peerPort, localIp, cur, proto,
                shardCount, cfg) == targetShard)
            return cur;
        cur = cur == lastPort ? firstPort : cast(ushort)(cur + 1);
    }
    return 0;
}

/// Picks the first free-range ephemeral port that steers to targetShard.
/// Returns 0 when no port in [firstPort, lastPort] matches targetShard.
ushort pickSteeredEphemeralPort(const ref ubyte[4] localIp, const ref ubyte[4] peerIp,
        ushort peerPort, ubyte proto, ushort targetShard, ushort shardCount,
        ushort startPort, ushort firstPort, ushort lastPort,
        ulong seed = DEFAULT_FLOW_STEER_SEED)
{
    FlowSteerConfig cfg = FlowSteerConfig.defaultSoftware(seed);
    return pickSteeredEphemeralPortWithConfig(localIp, peerIp, peerPort, proto,
            targetShard, shardCount, startPort, firstPort, lastPort, cfg);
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

/// Classifies an IPv6 Ethernet payload for per-queue shard steering (`Ticket 697ed8dc39`).
private FlowSteerResult classifyIpv6FlowFrame(ref PacketSlice ps, size_t frameLen,
        ushort shardCount, const ref FlowSteerConfig cfg)
{
    FlowSteerResult res;
    Ipv6Header ip6;
    if (!parseIpv6Header(ps, ip6) || !ip6.isValid())
        return res;

    immutable size_t payLen = ip6.payloadLength();
    if (frameLen < ETH_HLEN + IPV6_HLEN + payLen)
        return res;

    immutable size_t l4Avail = ps.remaining() < payLen ? ps.remaining() : payLen;
    const(ubyte)[] l4 = ps.data()[0 .. l4Avail];
    PacketSlice l4Slice = PacketSlice(l4);
    ubyte nextHdr = ip6.nextHeader;

    // Walk Hop-by-Hop, Destination Options, and zero-Segments-Left Routing
    // headers so extension headers do not steer flows to shard 0.
    foreach (_step; 0 .. IPV6_MAX_EXT_HEADERS)
    {
        if (nextHdr != IPPROTO_HOPOPTS && nextHdr != IPPROTO_DSTOPTS
                && nextHdr != IPPROTO_ROUTING)
            break;
        if (l4Slice.remaining() < 8)
            break;
        const(ubyte)[] extHdr;
        if (!l4Slice.peek(8, extHdr))
            break;
        if (nextHdr == IPPROTO_ROUTING && extHdr[3] != 0)
            break;
        immutable size_t hdrLen = (cast(size_t) extHdr[1] + 1) * 8;
        if (!l4Slice.skip(hdrLen))
            break;
        nextHdr = extHdr[0];
    }
    l4 = l4Slice.data();

    if (nextHdr == IPPROTO_TCP)
    {
        TcpHeader th;
        if (!parseTcpHeader(l4Slice, th) || !th.isValid())
            return res;
        FlowTuple tup = FlowTuple.fromV6Bytes(ip6.dstAddr, th.dstPort(),
                ip6.srcAddr, th.srcPort(), IPPROTO_TCP);
        res.kind = FlowSteerKind.flowTcp;
        res.tuple = canonicalSymmetricTuple(tup);
        if (cfg.mode == FlowSteerMode.toeplitzRss)
        {
            res.hash = toeplitzHashIpv6L4(ip6.srcAddr, ip6.dstAddr,
                    th.srcPort(), th.dstPort(), cfg.rssKey);
            res.shard = shardForHashWithConfig(res.hash, shardCount, cfg);
        }
        else if (cfg.mode == FlowSteerMode.hardwareRss)
        {
            res.hash = 0;
            res.shard = 0;
        }
        else
        {
            res.hash = symmetricFlowHash(tup, cfg.seed);
            res.shard = shardForHash(res.hash, shardCount);
        }
        return res;
    }

    if (nextHdr == IPPROTO_UDP)
    {
        UdpHeader uh;
        if (!parseUdpHeader(l4Slice, uh) || !uh.isValid())
            return res;
        FlowTuple tup = FlowTuple.fromV6Bytes(ip6.dstAddr, uh.dstPort(),
                ip6.srcAddr, uh.srcPort(), IPPROTO_UDP);
        res.kind = FlowSteerKind.flowUdp;
        res.tuple = canonicalSymmetricTuple(tup);
        if (cfg.mode == FlowSteerMode.toeplitzRss)
        {
            res.hash = toeplitzHashIpv6L4(ip6.srcAddr, ip6.dstAddr,
                    uh.srcPort(), uh.dstPort(), cfg.rssKey);
            res.shard = shardForHashWithConfig(res.hash, shardCount, cfg);
        }
        else if (cfg.mode == FlowSteerMode.hardwareRss)
        {
            res.hash = 0;
            res.shard = 0;
        }
        else
        {
            res.hash = symmetricFlowHash(tup, cfg.seed);
            res.shard = shardForHash(res.hash, shardCount);
        }
        return res;
    }

    if (nextHdr == IPPROTO_ICMPV6)
    {
        if (l4.length >= ICMPV6_HLEN + IPV6_HLEN + 4
                && (l4[0] == ICMPV6_DEST_UNREACH || l4[0] == ICMPV6_PACKET_TOO_BIG
                    || l4[0] == ICMPV6_TIME_EXCEEDED || l4[0] == ICMPV6_PARAM_PROBLEM))
        {
            PacketSlice inner = PacketSlice(l4[ICMPV6_HLEN .. $]);
            Ipv6Header innerIp;
            if (parseIpv6Header(inner, innerIp) && innerIp.isValid()
                    && (innerIp.nextHeader == IPPROTO_TCP || innerIp.nextHeader == IPPROTO_UDP)
                    && inner.remaining() >= 4)
            {
                ushort innerSrcPort;
                ushort innerDstPort;
                if (readU16BE(inner.data()[0 .. 2], innerSrcPort)
                        && readU16BE(inner.data()[2 .. 4], innerDstPort))
                {
                    FlowTuple tup = FlowTuple.fromV6Bytes(innerIp.srcAddr, innerSrcPort,
                            innerIp.dstAddr, innerDstPort, innerIp.nextHeader);
                    res.kind = FlowSteerKind.icmpErrorFlow;
                    res.tuple = canonicalSymmetricTuple(tup);
                    if (cfg.mode == FlowSteerMode.toeplitzRss)
                    {
                        res.hash = toeplitzHashIpv6L4(innerIp.dstAddr, innerIp.srcAddr,
                                innerDstPort, innerSrcPort, cfg.rssKey);
                        res.shard = shardForHashWithConfig(res.hash, shardCount, cfg);
                    }
                    else if (cfg.mode == FlowSteerMode.hardwareRss)
                    {
                        res.hash = 0;
                        res.shard = 0;
                    }
                    else
                    {
                        res.hash = symmetricFlowHash(tup, cfg.seed);
                        res.shard = shardForHash(res.hash, shardCount);
                    }
                    return res;
                }
            }
        }
        res.kind = FlowSteerKind.control;
        return res;
    }

    res.kind = FlowSteerKind.control;
    return res;
}

@("IPv6 flow steering is symmetric in software and Toeplitz RSS modes")
unittest
{
    ubyte[16] a6 = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    ubyte[16] b6 = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    auto tFwd = FlowTuple.fromV6Bytes(a6, 80, b6, 54321, IPPROTO_TCP);
    auto tRev = FlowTuple.fromV6Bytes(b6, 54321, a6, 80, IPPROTO_TCP);
    assert(symmetricFlowHash(tFwd) == symmetricFlowHash(tRev));
    assert(toeplitzHashIpv6L4(a6, b6, 80, 54321) == toeplitzHashIpv6L4(b6, a6, 54321, 80));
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

@("Toeplitz RSS matches Microsoft NDIS vectors and steers asymmetric and symmetric flows")
unittest
{
    // Official Microsoft NDIS RSS IPv4+TCP 5-tuple test vectors.
    static struct NdisVec
    {
        ubyte[4] srcIp;
        ushort srcPort;
        ubyte[4] dstIp;
        ushort dstPort;
        uint wantHash;
    }

    static immutable NdisVec[4] vecs = [
        NdisVec([199, 92, 111, 2], 14230, [65, 69, 140, 83], 4739, 0xc626_b0eau),
        NdisVec([24, 19, 198, 95], 12898, [12, 22, 207, 184], 38024, 0x5c2b_394au),
        NdisVec([38, 27, 205, 30], 48228, [209, 142, 163, 6], 2217, 0xafc7_327fu),
        NdisVec([153, 39, 163, 191], 44251, [202, 188, 127, 2], 1303, 0x10e8_28a2u),
    ];
    foreach (v; vecs)
        assert(toeplitzHashIpv4L4(v.srcIp, v.dstIp, v.srcPort, v.dstPort,
                DEFAULT_RSS_KEY) == v.wantHash);

    // Symmetric Toeplitz key hashes both directions identically.
    static immutable ubyte[4] guest = [10, 0, 2, 15];
    static immutable ubyte[4] peer = [10, 0, 2, 2];
    ubyte[128] fwd;
    ubyte[128] rev;
    immutable size_t fLen = buildTestTcpFrame(peer, 41234, guest, 7, fwd[]);
    immutable size_t rLen = buildTestTcpFrame(guest, 7, peer, 41234, rev[]);
    FlowSteerConfig symCfg = FlowSteerConfig.toeplitz(4, SYMMETRIC_RSS_KEY, 128);
    FlowSteerResult sf = classifyFlowFrameWithConfig(fwd[0 .. fLen], 4, symCfg);
    FlowSteerResult sr = classifyFlowFrameWithConfig(rev[0 .. rLen], 4, symCfg);
    assert(sf.kind == FlowSteerKind.flowTcp && sf.hash == sr.hash && sf.shard == sr.shard);

    // Asymmetric DEFAULT_RSS_KEY + RETA picks outbound ephemeral ports whose replies hit targetShard.
    FlowSteerConfig asymCfg = FlowSteerConfig.toeplitz(4, DEFAULT_RSS_KEY, 128);
    foreach (ushort target; 0 .. 4)
    {
        ushort p = pickSteeredEphemeralPortWithConfig(guest, peer, 443, IPPROTO_UDP,
                target, 4, 49152, 49152, 65535, asymCfg);
        assert(p >= 49152);
        ubyte[128] reply;
        immutable size_t repLen = buildTestUdpFrame(peer, 443, guest, p, reply[]);
        FlowSteerResult repRes = classifyFlowFrameWithConfig(reply[0 .. repLen], 4, asymCfg);
        assert(repRes.kind == FlowSteerKind.flowUdp && repRes.shard == target);
    }

    // hardwareTrust mode leaves shard selection to the NIC.
    FlowSteerConfig hwCfg = FlowSteerConfig.hardwareTrust();
    FlowSteerResult hwRes = classifyFlowFrameWithConfig(fwd[0 .. fLen], 4, hwCfg);
    assert(hwRes.kind == FlowSteerKind.flowTcp && hwRes.shard == 0);
}
