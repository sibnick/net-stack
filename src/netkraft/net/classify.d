/// Zero-copy early packet classifier and shared PolicyState (ticket 745b0cb532).
///
/// Inspects only the first 64 to 128 bytes of an incoming frame so bad traffic
/// drops before any ring copy. Works on both flat DMA buffers and HDS buffers.
module netkraft.net.classify;

import netkraft.net.flow_table : FlowHashMap, FlowTuple, nextPow2AtLeast;
import netkraft.net.wire.endian : readU16BE, readU32BE, writeU16BE, writeU32BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_ARP, ETH_P_IP, EthHeader,
    ICMP_DEST_UNREACH, ICMP_TIME_EXCEEDED, IPPROTO_ICMP, IPPROTO_TCP,
    IPPROTO_UDP, IPV4_HLEN_MIN, Ipv4Header, TcpHeader, UdpHeader, UDP_HLEN,
    parseEthHeader, parseIpv4Header, parseTcpHeader, parseUdpHeader;
import netkraft.net.wire.slice : PacketSlice;

@safe @nogc nothrow:

/// Classification verdict controlling early drop and priority RX ring routing.
enum ClassifyVerdict : ubyte
{
    drop = 0,
    control = 1,
    high = 2,
    normal = 3,
    low = 4,
}

/// Phase 1 controlled UDP fast-path token version and wire length (16 bytes).
enum ubyte UDP_TOKEN_VERSION = 1;
enum size_t UDP_TOKEN_LEN = 16;

/// Policy table sizing constants.
enum size_t POLICY_KEY_SLOTS = 4;
enum size_t DEFAULT_POLICY_FLOWS = 1024;
enum uint DEFAULT_REPLAY_WINDOW_SEC = 30;
enum uint DEFAULT_FUTURE_SKEW_SEC = 5;

private ulong rotl64(ulong x, uint b) pure @nogc nothrow
{
    return (x << b) | (x >> (64 - b));
}

private void sipRound(ref ulong v0, ref ulong v1, ref ulong v2, ref ulong v3) pure @nogc nothrow
{
    v0 += v1;
    v1 = rotl64(v1, 13);
    v1 ^= v0;
    v0 = rotl64(v0, 32);
    v2 += v3;
    v3 = rotl64(v3, 16);
    v3 ^= v2;
    v0 += v3;
    v3 = rotl64(v3, 21);
    v3 ^= v0;
    v2 += v1;
    v1 = rotl64(v1, 17);
    v1 ^= v2;
    v2 = rotl64(v2, 32);
}

private ulong readLe64(const(ubyte)[] bytes) pure @nogc nothrow
{
    ulong v = 0;
    foreach (i; 0 .. 8)
        v |= cast(ulong) bytes[i] << (i * 8);
    return v;
}

/// Reads a big-endian 64-bit integer from an 8-byte slice.
ulong readU64BE(const(ubyte)[] bytes) pure @nogc nothrow
{
    ulong v = 0;
    foreach (i; 0 .. 8)
        v = (v << 8) | bytes[i];
    return v;
}

/// Writes a big-endian 64-bit integer into an 8-byte slice.
void writeU64BE(ubyte[] bytes, ulong v) pure @nogc nothrow
{
    foreach (i; 0 .. 8)
        bytes[i] = cast(ubyte)((v >> (56 - i * 8)) & 0xFF);
}

/// Constant-time 64-bit comparison for MAC checks.
bool ctEq64(ulong a, ulong b) pure @nogc nothrow
{
    return (a ^ b) == 0;
}

/// Computes standard SipHash-2-4 over msg using a 128-bit key.
ulong sipHash24(const(ubyte)[] msg, const ref ubyte[16] key) pure @nogc nothrow
{
    immutable ulong k0 = readLe64(key[0 .. 8]);
    immutable ulong k1 = readLe64(key[8 .. 16]);

    ulong v0 = 0x736f_6d65_7073_6575UL ^ k0;
    ulong v1 = 0x646f_7261_6e64_6f6dUL ^ k1;
    ulong v2 = 0x6c79_6765_6e65_7261UL ^ k0;
    ulong v3 = 0x7465_6462_7974_6573UL ^ k1;

    size_t i = 0;
    while (i + 8 <= msg.length)
    {
        immutable ulong m = readLe64(msg[i .. i + 8]);
        v3 ^= m;
        sipRound(v0, v1, v2, v3);
        sipRound(v0, v1, v2, v3);
        v0 ^= m;
        i += 8;
    }

    ulong b = (cast(ulong) msg.length & 0xFFUL) << 56;
    immutable size_t rem = msg.length - i;
    foreach (k; 0 .. rem)
        b |= cast(ulong) msg[i + k] << (k * 8);

    v3 ^= b;
    sipRound(v0, v1, v2, v3);
    sipRound(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xff;
    sipRound(v0, v1, v2, v3);
    sipRound(v0, v1, v2, v3);
    sipRound(v0, v1, v2, v3);
    sipRound(v0, v1, v2, v3);

    return v0 ^ v1 ^ v2 ^ v3;
}

/// Computes the 64-bit SipHash-2-4 MAC for a Phase 1 UDP fast-path token.
ulong computeUdpTokenMac(const FlowTuple tuple, ubyte ver, ubyte tier,
        ushort keyId, uint timestampSec, const ref ubyte[16] key) pure @nogc nothrow
{
    ubyte[20] input;
    writeU32BE(input[0 .. 4], tuple.peerIp);
    writeU32BE(input[4 .. 8], tuple.localIp);
    writeU16BE(input[8 .. 10], tuple.peerPort);
    writeU16BE(input[10 .. 12], tuple.localPort);
    input[12] = ver;
    input[13] = tier;
    writeU16BE(input[14 .. 16], keyId);
    writeU32BE(input[16 .. 20], timestampSec);
    return sipHash24(input[], key);
}

/// Writes a 16-byte Phase 1 UDP token into outBuf[0 .. 16].
bool writeUdpToken(ubyte[] outBuf, const FlowTuple tuple, ClassifyVerdict tier,
        ushort keyId, uint timestampSec, const ref ubyte[16] key) pure @nogc nothrow
{
    if (outBuf.length < UDP_TOKEN_LEN)
        return false;
    outBuf[0] = UDP_TOKEN_VERSION;
    outBuf[1] = cast(ubyte) tier;
    writeU16BE(outBuf[2 .. 4], keyId);
    writeU32BE(outBuf[4 .. 8], timestampSec);
    immutable ulong mac = computeUdpTokenMac(tuple, UDP_TOKEN_VERSION,
            cast(ubyte) tier, keyId, timestampSec, key);
    writeU64BE(outBuf[8 .. 16], mac);
    return true;
}

/// Per-tier token-bucket rate limiter. Unconfigured buckets allow all packets.
struct TokenBucket
{
@safe @nogc nothrow pure:
    bool configured;
    ulong tokens;
    ulong capacity;
    ulong refillPerSec;
    ulong lastRefillMs;

    /// Enables and fills the token bucket at nowMs.
    void configure(ulong cap, ulong ratePerSec, ulong nowMs)
    {
        configured = true;
        capacity = cap;
        tokens = cap;
        refillPerSec = ratePerSec;
        lastRefillMs = nowMs;
    }

    /// Disables rate limiting for this tier.
    void disable()
    {
        this = TokenBucket.init;
    }

    /// Refills elapsed tokens and consumes cost. Returns false when exhausted.
    bool consume(ulong nowMs, ulong cost = 1)
    {
        if (!configured)
            return true;
        if (nowMs > lastRefillMs && refillPerSec > 0)
        {
            immutable ulong elapsedMs = nowMs - lastRefillMs;
            immutable ulong added = (elapsedMs * refillPerSec) / 1000UL;
            if (added > 0)
            {
                ulong next = tokens + added;
                tokens = next > capacity ? capacity : next;
                lastRefillMs += (added * 1000UL) / refillPerSec;
            }
        }
        if (tokens < cost)
            return false;
        tokens -= cost;
        return true;
    }
}

/// Rotating 128-bit SipHash key slot with optional expiry timestamp.
struct PolicyKey
{
    bool active;
    ushort keyId;
    ubyte[16] key;
    ulong expiresMs;
}

/// Flow table entry overriding per-flow tier or banning abusive tuples.
struct FlowEntry
{
    ClassifyVerdict tier;
    ulong expiresMs;
}

/// Classifier counters for diagnostics and flood tests.
struct PolicyStats
{
    ulong[5] verdictCounts;
    ulong tokenValid;
    ulong tokenInvalid;
    ulong tokenReplay;
    ulong flowHits;
    ulong rateLimited;
}

/// Shared application-to-driver classification policy.
struct PolicyStateT(size_t MaxFlows = DEFAULT_POLICY_FLOWS)
{
@safe @nogc nothrow:
    ubyte loadLevel;
    bool udpTokenEnabled;
    bool requireUdpToken;
    uint replayWindowSec = DEFAULT_REPLAY_WINDOW_SEC;
    uint maxFutureSkewSec = DEFAULT_FUTURE_SKEW_SEC;
    FlowHashMap!(FlowEntry, nextPow2AtLeast(MaxFlows * 2)) flows;
    PolicyKey[POLICY_KEY_SLOTS] keys;
    TokenBucket[5] buckets;
    PolicyStats stats;

    /// Sets load watermark clamped to [0, 3].
    void setLoadLevel(ubyte level) pure
    {
        loadLevel = level > 3 ? 3 : level;
    }

    /// Promotes a 5-tuple to tier until expiresMs (0 means no expiry).
    bool promoteFlow(const FlowTuple tuple, ClassifyVerdict tier, ulong expiresMs = 0) pure
    {
        return flows.insert(tuple, FlowEntry(tier, expiresMs));
    }

    /// Bans a 5-tuple to drop until expiresMs (0 means no expiry).
    bool banFlow(const FlowTuple tuple, ulong expiresMs = 0) pure
    {
        return flows.insert(tuple, FlowEntry(ClassifyVerdict.drop, expiresMs));
    }

    /// Removes a 5-tuple from the flow table.
    bool removeFlow(const FlowTuple tuple) pure
    {
        return flows.remove(tuple);
    }

    /// Looks up a flow override and evicts expired entries on access.
    bool lookupFlow(const FlowTuple tuple, ulong nowMs, out ClassifyVerdict tier) pure
    {
        FlowEntry entry;
        if (!flows.lookup(tuple, entry))
            return false;
        if (entry.expiresMs != 0 && nowMs >= entry.expiresMs)
        {
            flows.remove(tuple);
            return false;
        }
        tier = entry.tier;
        return true;
    }

    /// Installs or updates a 128-bit SipHash key by keyId.
    void installKey(ushort keyId, const ref ubyte[16] key, ulong expiresMs = 0) pure
    {
        foreach (ref k; keys)
        {
            if (k.active && k.keyId == keyId)
            {
                k.key = key;
                k.expiresMs = expiresMs;
                return;
            }
        }
        size_t chosen = 0;
        bool foundEmpty = false;
        foreach (i, ref k; keys)
        {
            if (!k.active)
            {
                chosen = i;
                foundEmpty = true;
                break;
            }
        }
        if (!foundEmpty)
        {
            ulong earliest = ulong.max;
            foreach (i, ref k; keys)
            {
                if (k.expiresMs != 0 && k.expiresMs < earliest)
                {
                    earliest = k.expiresMs;
                    chosen = i;
                }
            }
        }
        keys[chosen] = PolicyKey(true, keyId, key, expiresMs);
    }

    /// Activates newKeyId and gives older active keys a grace window until nowMs + graceMs.
    void rotateKey(ushort newKeyId, const ref ubyte[16] newKey, ulong nowMs, ulong graceMs) pure
    {
        immutable ulong deadline = nowMs + graceMs;
        foreach (ref k; keys)
        {
            if (k.active && k.keyId != newKeyId)
            {
                if (k.expiresMs == 0 || k.expiresMs > deadline)
                    k.expiresMs = deadline;
            }
        }
        installKey(newKeyId, newKey, 0);
    }

    /// Revokes keyId immediately.
    void revokeKey(ushort keyId) pure
    {
        foreach (ref k; keys)
            if (k.active && k.keyId == keyId)
                k = PolicyKey.init;
    }

    /// Finds an active, non-expired key by keyId.
    bool findActiveKey(ushort keyId, ulong nowMs, out ubyte[16] key) const pure
    {
        foreach (ref k; keys)
        {
            if (k.active && k.keyId == keyId && (k.expiresMs == 0 || nowMs < k.expiresMs))
            {
                key = k.key;
                return true;
            }
        }
        return false;
    }

    /// Configures token-bucket rate limiting for one verdict tier.
    void configureBucket(ClassifyVerdict tier, ulong cap, ulong ratePerSec, ulong nowMs) pure
    {
        buckets[tier].configure(cap, ratePerSec, nowMs);
    }
}

/// Default PolicyState capacity (1024 concurrent flow overrides).
alias PolicyState = PolicyStateT!DEFAULT_POLICY_FLOWS;

private ClassifyVerdict finalizeVerdict(size_t MaxFlows)(ref PolicyStateT!MaxFlows policy,
        ClassifyVerdict v, ulong nowMs) @safe @nogc nothrow
{
    if (policy.loadLevel >= 2 && v == ClassifyVerdict.low)
        v = ClassifyVerdict.drop;
    if (policy.loadLevel >= 3 && v == ClassifyVerdict.normal)
        v = ClassifyVerdict.drop;

    if (v != ClassifyVerdict.drop && !policy.buckets[v].consume(nowMs))
    {
        policy.stats.rateLimited += 1;
        v = ClassifyVerdict.drop;
    }
    policy.stats.verdictCounts[v] += 1;
    return v;
}

/// Classifies an inbound Ethernet frame from its prefix slice headView and
/// wire length totalLen without copying payload bytes.
ClassifyVerdict classifyPacket(size_t MaxFlows)(ref PolicyStateT!MaxFlows policy,
        const(ubyte)[] headView, size_t totalLen, ulong nowMs) @safe @nogc nothrow
{
    if (headView.length < ETH_HLEN || totalLen < headView.length)
        return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);

    PacketSlice ps = PacketSlice(headView);
    EthHeader eth;
    if (!parseEthHeader(ps, eth))
        return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);

    immutable ushort et = eth.etherType();
    if (et == ETH_P_ARP)
        return finalizeVerdict(policy, ClassifyVerdict.control, nowMs);
    if (et != ETH_P_IP)
        return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);

    Ipv4Header ipHdr;
    if (!parseIpv4Header(ps, ipHdr) || !ipHdr.isValid())
        return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);

    immutable size_t ihlBytes = ipHdr.headerLength();
    if (ihlBytes > headView.length - ETH_HLEN || totalLen < ETH_HLEN + ipHdr.totalLength())
        return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);

    if (ihlBytes > IPV4_HLEN_MIN)
    {
        const(ubyte)[] ipOpts;
        if (!ps.take(ihlBytes - IPV4_HLEN_MIN, ipOpts))
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
    }

    if (ipHdr.fragOffset() != 0 || ipHdr.moreFragments())
        return finalizeVerdict(policy, ClassifyVerdict.low, nowMs);

    if (ipHdr.protocol == IPPROTO_ICMP)
    {
        ubyte icmpType;
        if (ps.peekU8(icmpType) && (icmpType == ICMP_DEST_UNREACH
                || icmpType == ICMP_TIME_EXCEEDED))
            return finalizeVerdict(policy, ClassifyVerdict.control, nowMs);
        return finalizeVerdict(policy, ClassifyVerdict.normal, nowMs);
    }

    if (ipHdr.protocol == IPPROTO_TCP)
    {
        TcpHeader th;
        if (!parseTcpHeader(ps, th) || !th.isValid())
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        if (th.isSyn() && th.isFin())
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);

        FlowTuple tuple = FlowTuple.fromBytes(ipHdr.dstAddr, th.dstPort(),
                ipHdr.srcAddr, th.srcPort(), IPPROTO_TCP);
        ClassifyVerdict fTier;
        if (policy.lookupFlow(tuple, nowMs, fTier))
        {
            policy.stats.flowHits += 1;
            return finalizeVerdict(policy, fTier, nowMs);
        }
        if (policy.loadLevel >= 2 && th.isSyn() && !th.isAck())
            return finalizeVerdict(policy, ClassifyVerdict.low, nowMs);
        return finalizeVerdict(policy, ClassifyVerdict.normal, nowMs);
    }

    if (ipHdr.protocol == IPPROTO_UDP)
    {
        UdpHeader uh;
        if (!parseUdpHeader(ps, uh) || !uh.isValid())
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);

        FlowTuple tuple = FlowTuple.fromBytes(ipHdr.dstAddr, uh.dstPort(),
                ipHdr.srcAddr, uh.srcPort(), IPPROTO_UDP);
        ClassifyVerdict fTier;
        if (policy.lookupFlow(tuple, nowMs, fTier))
        {
            policy.stats.flowHits += 1;
            return finalizeVerdict(policy, fTier, nowMs);
        }

        const(ubyte)[] tok;
        if (policy.udpTokenEnabled && ps.peek(UDP_TOKEN_LEN, tok))
        {
            if (tok[0] == UDP_TOKEN_VERSION)
            {
                immutable ubyte tierRaw = tok[1];
                if (tierRaw < ClassifyVerdict.control || tierRaw > ClassifyVerdict.low)
                {
                    policy.stats.tokenInvalid += 1;
                    return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
                }

                ushort keyId;
                uint tsSec;
                readU16BE(tok[2 .. 4], keyId);
                readU32BE(tok[4 .. 8], tsSec);
                immutable ulong macGot = readU64BE(tok[8 .. 16]);

                immutable uint nowSec = cast(uint)(nowMs / 1000UL);
                immutable bool tsOk = (tsSec <= nowSec
                        && (nowSec - tsSec) <= policy.replayWindowSec)
                    || (tsSec > nowSec && (tsSec - nowSec) <= policy.maxFutureSkewSec);
                if (!tsOk)
                {
                    policy.stats.tokenReplay += 1;
                    return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
                }

                ubyte[16] key;
                if (!policy.findActiveKey(keyId, nowMs, key))
                {
                    policy.stats.tokenInvalid += 1;
                    return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
                }

                immutable ulong macWant = computeUdpTokenMac(tuple, tok[0],
                        tierRaw, keyId, tsSec, key);
                if (!ctEq64(macGot, macWant))
                {
                    policy.stats.tokenInvalid += 1;
                    return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
                }

                policy.stats.tokenValid += 1;
                return finalizeVerdict(policy, cast(ClassifyVerdict) tierRaw, nowMs);
            }
        }

        if (policy.requireUdpToken)
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        return finalizeVerdict(policy,
                policy.udpTokenEnabled ? ClassifyVerdict.low : ClassifyVerdict.normal, nowMs);
    }

    return finalizeVerdict(policy, ClassifyVerdict.low, nowMs);
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

private size_t buildTestUdpFrame(const ref ubyte[4] srcIp, ushort sport,
        const ref ubyte[4] dstIp, ushort dport, const(ubyte)[] payload, ubyte[] outBuf) pure @nogc nothrow
{
    import netkraft.net.wire.headers : writeEthHeader, writeIpv4Header, writeUdpHeader;
    import netkraft.net.wire.slice : MutPacketSlice;

    immutable size_t udpLen = UDP_HLEN + payload.length;
    immutable size_t ipTotal = IPV4_HLEN_MIN + udpLen;
    immutable size_t total = ETH_HLEN + ipTotal;
    if (outBuf.length < total)
        return 0;

    EthHeader eh;
    eh.dstMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    eh.srcMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    eh.etherType(ETH_P_IP);
    auto es = MutPacketSlice(outBuf[0 .. ETH_HLEN]);
    if (!writeEthHeader(es, eh))
        return 0;

    Ipv4Header ih;
    ih.setVersionIhl(4, 5);
    ih.totalLength(cast(ushort) ipTotal);
    ih.ttl = 64;
    ih.protocol = IPPROTO_UDP;
    ih.srcAddr = srcIp;
    ih.dstAddr = dstIp;
    auto is_ = MutPacketSlice(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    if (!writeIpv4Header(is_, ih))
        return 0;

    UdpHeader uh;
    uh.srcPort(sport);
    uh.dstPort(dport);
    uh.length(cast(ushort) udpLen);
    auto us = MutPacketSlice(outBuf[ETH_HLEN + IPV4_HLEN_MIN .. ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN]);
    if (!writeUdpHeader(us, uh))
        return 0;

    if (payload.length > 0)
        outBuf[ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN .. total] = payload[];
    return total;
}

private size_t buildTestTcpFrame(const ref ubyte[4] srcIp, ushort sport,
        const ref ubyte[4] dstIp, ushort dport, ubyte flags, ubyte[] outBuf) pure @nogc nothrow
{
    import netkraft.net.wire.headers : TCP_HLEN_MIN, writeEthHeader, writeIpv4Header, writeTcpHeader;
    import netkraft.net.wire.slice : MutPacketSlice;

    immutable size_t ipTotal = IPV4_HLEN_MIN + TCP_HLEN_MIN;
    immutable size_t total = ETH_HLEN + ipTotal;
    if (outBuf.length < total)
        return 0;

    EthHeader eh;
    eh.etherType(ETH_P_IP);
    auto es = MutPacketSlice(outBuf[0 .. ETH_HLEN]);
    if (!writeEthHeader(es, eh))
        return 0;

    Ipv4Header ih;
    ih.setVersionIhl(4, 5);
    ih.totalLength(cast(ushort) ipTotal);
    ih.ttl = 64;
    ih.protocol = IPPROTO_TCP;
    ih.srcAddr = srcIp;
    ih.dstAddr = dstIp;
    auto is_ = MutPacketSlice(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    if (!writeIpv4Header(is_, ih))
        return 0;

    TcpHeader th;
    th.srcPort(sport);
    th.dstPort(dport);
    th.setDataOffset(5);
    th.flags = flags;
    auto ts = MutPacketSlice(outBuf[ETH_HLEN + IPV4_HLEN_MIN .. total]);
    if (!writeTcpHeader(ts, th))
        return 0;
    return total;
}

@("SipHash-2-4 matches official Aumasson-Bernstein 15-byte test vector")
unittest
{
    static immutable ubyte[16] key = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    ];
    static immutable ubyte[15] msg = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e
    ];
    assert(sipHash24(msg[], key) == 0xa129_ca61_49be_45e5UL);
    assert(ctEq64(0x1234UL, 0x1234UL));
    assert(!ctEq64(0x1234UL, 0x1235UL));
}

@("classifyPacket verifies UDP tokens across flat and 64-byte HDS views")
unittest
{
    static PolicyState p;
    p = PolicyState.init;
    p.udpTokenEnabled = true;

    static immutable ubyte[16] key1 = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
    ];
    static immutable ubyte[16] key2 = [
        16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1
    ];
    p.installKey(1, key1);

    static immutable ubyte[4] srcIp = [10, 0, 2, 2];
    static immutable ubyte[4] dstIp = [10, 0, 2, 15];
    auto tuple = FlowTuple.fromBytes(dstIp, 7777, srcIp, 40000, IPPROTO_UDP);

    ubyte[1500] frame;
    ubyte[1458] udpPayload;
    udpPayload[] = 0xAA;
    assert(writeUdpToken(udpPayload[0 .. UDP_TOKEN_LEN], tuple, ClassifyVerdict.high, 1, 100, key1));
    immutable size_t fullLen = buildTestUdpFrame(srcIp, 40000, dstIp, 7777, udpPayload[], frame[]);
    assert(fullLen == 1500);

    // Both full DMA view and 64-byte HDS header view authenticate to high.
    assert(classifyPacket(p, frame[0 .. fullLen], fullLen, 105_000) == ClassifyVerdict.high);
    assert(classifyPacket(p, frame[0 .. 64], fullLen, 105_000) == ClassifyVerdict.high);
    assert(p.stats.tokenValid == 2);

    // Tampered MAC drops.
    frame[57] ^= 0x01;
    assert(classifyPacket(p, frame[0 .. 64], fullLen, 105_000) == ClassifyVerdict.drop);
    frame[57] ^= 0x01;

    // Tampered tier drops.
    frame[ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN + 1] = cast(ubyte) ClassifyVerdict.control;
    assert(classifyPacket(p, frame[0 .. 64], fullLen, 105_000) == ClassifyVerdict.drop);
    frame[ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN + 1] = cast(ubyte) ClassifyVerdict.high;

    // Tampered peer port drops.
    writeU16BE(frame[ETH_HLEN + IPV4_HLEN_MIN .. ETH_HLEN + IPV4_HLEN_MIN + 2], 40001);
    assert(classifyPacket(p, frame[0 .. 64], fullLen, 105_000) == ClassifyVerdict.drop);
    writeU16BE(frame[ETH_HLEN + IPV4_HLEN_MIN .. ETH_HLEN + IPV4_HLEN_MIN + 2], 40000);

    // Replay past window and excessive future skew both drop.
    assert(classifyPacket(p, frame[0 .. 64], fullLen, 131_000) == ClassifyVerdict.drop);
    assert(classifyPacket(p, frame[0 .. 64], fullLen, 94_000) == ClassifyVerdict.drop);
    assert(p.stats.tokenReplay == 2);

    // Key rotation: key1 stays valid during grace window, fails after; key2 works at once.
    p.rotateKey(2, key2, 105_000, 10_000);
    assert(classifyPacket(p, frame[0 .. 64], fullLen, 114_000) == ClassifyVerdict.high);
    assert(classifyPacket(p, frame[0 .. 64], fullLen, 115_000) == ClassifyVerdict.drop);
    assert(writeUdpToken(frame[ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN .. ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN + UDP_TOKEN_LEN],
            tuple, ClassifyVerdict.high, 2, 116, key2));
    assert(classifyPacket(p, frame[0 .. 64], fullLen, 116_000) == ClassifyVerdict.high);
}

@("classifyPacket handles flow table, load shedding, token buckets, ARP, and malformed frames")
unittest
{
    import netkraft.net.wire.headers : TCP_FIN, TCP_SYN, writeEthHeader;
    import netkraft.net.wire.slice : MutPacketSlice;

    static PolicyState p;
    p = PolicyState.init;
    p.udpTokenEnabled = true;

    static immutable ubyte[4] srcIp = [10, 0, 2, 2];
    static immutable ubyte[4] dstIp = [10, 0, 2, 15];

    // ARP -> control; truncated -> drop.
    ubyte[64] arp;
    EthHeader eh;
    eh.etherType(ETH_P_ARP);
    auto es = MutPacketSlice(arp[0 .. ETH_HLEN]);
    assert(writeEthHeader(es, eh));
    assert(classifyPacket(p, arp[0 .. 60], 60, 1000) == ClassifyVerdict.control);
    assert(classifyPacket(p, arp[0 .. 10], 10, 1000) == ClassifyVerdict.drop);

    // TCP SYN+FIN -> drop.
    ubyte[128] tcpBuf;
    immutable size_t synFinLen = buildTestTcpFrame(srcIp, 50000, dstIp, 80,
            cast(ubyte)(TCP_SYN | TCP_FIN), tcpBuf[]);
    assert(classifyPacket(p, tcpBuf[0 .. synFinLen], synFinLen, 1000) == ClassifyVerdict.drop);

    // Normal TCP SYN sheds to low -> drop at loadLevel 2 unless promoted.
    immutable size_t synLen = buildTestTcpFrame(srcIp, 50001, dstIp, 80, TCP_SYN, tcpBuf[]);
    assert(classifyPacket(p, tcpBuf[0 .. synLen], synLen, 1000) == ClassifyVerdict.normal);
    p.setLoadLevel(2);
    assert(classifyPacket(p, tcpBuf[0 .. synLen], synLen, 1000) == ClassifyVerdict.drop);

    auto tcpFlow = FlowTuple.fromBytes(dstIp, 80, srcIp, 50001, IPPROTO_TCP);
    assert(p.promoteFlow(tcpFlow, ClassifyVerdict.high, 5000));
    assert(classifyPacket(p, tcpBuf[0 .. synLen], synLen, 2000) == ClassifyVerdict.high);
    // Ban overrides promotion immediately.
    assert(p.banFlow(tcpFlow, 5000));
    assert(classifyPacket(p, tcpBuf[0 .. synLen], synLen, 2001) == ClassifyVerdict.drop);
    // Expiry clears flow override.
    assert(p.promoteFlow(tcpFlow, ClassifyVerdict.high, 3000));
    assert(classifyPacket(p, tcpBuf[0 .. synLen], synLen, 3000) == ClassifyVerdict.drop);

    // Load level 3 sheds normal TCP ACK too.
    immutable size_t ackLen = buildTestTcpFrame(srcIp, 50002, dstIp, 80, 0x10, tcpBuf[]);
    assert(classifyPacket(p, tcpBuf[0 .. ackLen], ackLen, 3000) == ClassifyVerdict.normal);
    p.setLoadLevel(3);
    assert(classifyPacket(p, tcpBuf[0 .. ackLen], ackLen, 3000) == ClassifyVerdict.drop);

    // Token bucket exhaustion and time-based refill.
    p.setLoadLevel(0);
    p.configureBucket(ClassifyVerdict.normal, 2, 10, 10_000);
    assert(classifyPacket(p, tcpBuf[0 .. ackLen], ackLen, 10_000) == ClassifyVerdict.normal);
    assert(classifyPacket(p, tcpBuf[0 .. ackLen], ackLen, 10_000) == ClassifyVerdict.normal);
    assert(classifyPacket(p, tcpBuf[0 .. ackLen], ackLen, 10_000) == ClassifyVerdict.drop);
    assert(p.stats.rateLimited == 1);
    assert(classifyPacket(p, tcpBuf[0 .. ackLen], ackLen, 10_100) == ClassifyVerdict.normal);
}
