/// Zero-copy early packet classifier and shared PolicyState (ticket 745b0cb532).
///
/// Inspects only the first 64 to 128 bytes of an incoming frame so bad traffic
/// drops before any ring copy. Works on both flat DMA buffers and HDS buffers.
module netkraft.net.classify;

import netkraft.net.flow_table : FlowHashMap, FlowTuple, nextPow2AtLeast;
import netkraft.net.ipv4.route : isBroadcastIp, isMulticastIp, isZeroIp;
import netkraft.net.wire.checksum : internetChecksum, transportChecksum, verifyChecksum;
import netkraft.net.wire.endian : readU16BE, readU32BE, writeU16BE, writeU32BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, EthHeader, ICMP_DEST_UNREACH,
    ICMP_TIME_EXCEEDED, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, IPV4_HLEN_MIN,
    Ipv4Header, TCP_ACK, TCP_HLEN_MIN, TCP_SYN, TcpHeader,
    UDP_HLEN, UdpHeader, parseEthHeader, parseIpv4Header, parseTcpHeader,
    parseUdpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader, writeUdpHeader;
import netkraft.net.wire.ipv6 : ICMPV6_DEST_UNREACH, ICMPV6_NEIGHBOR_ADVERT,
    ICMPV6_NEIGHBOR_SOLICIT, ICMPV6_PACKET_TOO_BIG, ICMPV6_REDIRECT, ICMPV6_ROUTER_ADVERT,
    ICMPV6_ROUTER_SOLICIT, ICMPV6_TIME_EXCEEDED, IPPROTO_DSTOPTS,
    IPPROTO_FRAGMENT, IPPROTO_HOPOPTS, IPPROTO_ICMPV6, IPPROTO_ROUTING,
    IPV6_HLEN, IPV6_MAX_EXT_HEADERS, Ipv6Header, parseIpv6Header;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;
import netkraft.util.checked : addSat, mulSat;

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

/// Phase 2 stateless TCP SYN-cookie constants (ticket c3871e6327).
enum ulong SYN_COOKIE_EPOCH_MS = 64_000UL;
enum size_t SYN_COOKIE_FRAME_LEN = 58;
static immutable ushort[8] SYN_COOKIE_MSS_TABLE = [
    536, 1220, 1300, 1380, 1400, 1440, 1460, 1480,
];

/// Phase 3 QUIC short-header DCID and stateless Retry constants (ticket e201e80a36).
enum ubyte QUIC_DCID_TAG_VERSION = 1;
enum size_t QUIC_DCID_LEN = 16;
enum ushort QUIC_DEFAULT_PORT = 443;
enum ubyte QUIC_RETRY_TOKEN_VERSION = 1;
enum size_t QUIC_RETRY_SCID_LEN = 4;
enum size_t QUIC_RETRY_TOKEN_LEN = 16;
enum size_t QUIC_RETRY_TAG_LEN = 16;
enum size_t QUIC_RETRY_MAX_CLIENT_SCID = 11;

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

/// Reads a big-endian 64-bit integer from an 8-byte slice (returns 0 if shorter than 8 bytes).
ulong readU64BE(const(ubyte)[] bytes) pure @nogc nothrow
{
    if (bytes.length < 8)
        return 0;
    ulong v = 0;
    foreach (i; 0 .. 8)
        v = (v << 8) | bytes[i];
    return v;
}

/// Writes a big-endian 64-bit integer into an 8-byte slice (no-op if shorter than 8 bytes).
void writeU64BE(ubyte[] bytes, ulong v) pure @nogc nothrow
{
    if (bytes.length < 8)
        return;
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
/// Domain-separated by input length: 20 bytes for IPv4, 44 bytes for IPv6.
ulong computeUdpTokenMac(const FlowTuple tuple, ubyte ver, ubyte tier, ushort keyId,
        uint timestampSec, const ref ubyte[16] key) pure @nogc nothrow
{
    if (tuple.isIpv6)
    {
        ubyte[44] input6;
        input6[0 .. 16] = tuple.peerIp6[];
        input6[16 .. 32] = tuple.localIp6[];
        writeU16BE(input6[32 .. 34], tuple.peerPort);
        writeU16BE(input6[34 .. 36], tuple.localPort);
        input6[36] = ver;
        input6[37] = tier;
        writeU16BE(input6[38 .. 40], keyId);
        writeU32BE(input6[40 .. 44], timestampSec);
        return sipHash24(input6[], key);
    }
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
            immutable ulong added = mulSat(elapsedMs, refillPerSec) / 1000UL;
            if (added > 0)
            {
                ulong next = addSat(tokens, added);
                tokens = next > capacity ? capacity : next;
                lastRefillMs = addSat(lastRefillMs, mulSat(added, 1000UL) / refillPerSec);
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
    ulong synCookieSent;
    ulong synCookieValid;
    ulong synCookieInvalid;
    ulong quicDcidValid;
    ulong quicDcidInvalid;
    ulong quicRetrySent;
    ulong quicRetryValid;
    ulong quicRetryInvalid;
}

/// Shared application-to-driver classification policy.
struct PolicyStateT(size_t MaxFlows = DEFAULT_POLICY_FLOWS)
{
@safe @nogc nothrow:
    ubyte loadLevel;
    bool udpTokenEnabled;
    bool requireUdpToken;
    bool synCookieEnabled;
    bool quicEnabled;
    ushort quicPort = QUIC_DEFAULT_PORT;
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

    /// Returns the preferred active key for outbound stateless tags.
    /// Prefers a non-expiring key (expiresMs == 0), else the latest-expiring active key.
    bool firstActiveKey(ulong nowMs, out ushort keyId, out ubyte[16] key) const pure
    {
        bool found = false;
        ulong bestExpiry = 0;
        foreach (ref k; keys)
        {
            if (!k.active || (k.expiresMs != 0 && nowMs >= k.expiresMs))
                continue;
            if (k.expiresMs == 0)
            {
                keyId = k.keyId;
                key = k.key;
                return true;
            }
            if (!found || k.expiresMs > bestExpiry)
            {
                keyId = k.keyId;
                key = k.key;
                bestExpiry = k.expiresMs;
                found = true;
            }
        }
        return found;
    }

    /// Configures token-bucket rate limiting for one verdict tier.
    void configureBucket(ClassifyVerdict tier, ulong cap, ulong ratePerSec, ulong nowMs) pure
    {
        buckets[tier].configure(cap, ratePerSec, nowMs);
    }

    /// Copies control-plane configuration into a private shard PolicyState.
    /// Leaves flow overrides and statistics reset so no mutable state is shared.
    void copyConfigFrom(const ref PolicyStateT!MaxFlows src) pure
    {
        loadLevel = src.loadLevel;
        udpTokenEnabled = src.udpTokenEnabled;
        requireUdpToken = src.requireUdpToken;
        synCookieEnabled = src.synCookieEnabled;
        quicEnabled = src.quicEnabled;
        quicPort = src.quicPort;
        replayWindowSec = src.replayWindowSec;
        maxFutureSkewSec = src.maxFutureSkewSec;
        keys = src.keys;
        foreach (i, ref b; buckets)
        {
            b = src.buckets[i];
            if (b.configured)
                b.tokens = b.capacity;
        }
        flows.clear();
        stats = PolicyStats.init;
    }
}

/// Default PolicyState capacity (1024 concurrent flow overrides).
alias PolicyState = PolicyStateT!DEFAULT_POLICY_FLOWS;

private ClassifyVerdict finalizeVerdict(size_t MaxFlows)(
        ref PolicyStateT!MaxFlows policy, ClassifyVerdict v, ulong nowMs) @safe @nogc nothrow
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

/// Maps requested TCP MSS down to the nearest 3-bit SYN-cookie table index.
ubyte encodeSynCookieMss(ushort mss) pure @safe @nogc nothrow
{
    foreach_reverse (i; 0 .. SYN_COOKIE_MSS_TABLE.length)
    {
        if (mss >= SYN_COOKIE_MSS_TABLE[i])
            return cast(ubyte) i;
    }
    return 0;
}

/// Decodes a 3-bit SYN-cookie MSS table index back to bytes.
ushort decodeSynCookieMss(ubyte idx) pure @safe @nogc nothrow
{
    return SYN_COOKIE_MSS_TABLE[idx & 0x07];
}

/// Computes a 32-bit SipHash-2-4 SYN cookie ISN carrying epoch, MSS index, and 24-bit MAC.
/// Domain-separated: `"NKSC"` (22B) for IPv4, `"NK6C"` (46B) for IPv6.
uint computeSynCookieIsn(const FlowTuple tuple, uint clientIsn, ubyte epoch5,
        ubyte mssIdx, const ref ubyte[16] key) pure @safe @nogc nothrow
{
    ulong mac;
    if (tuple.isIpv6)
    {
        ubyte[46] input6;
        input6[0] = cast(ubyte) 'N';
        input6[1] = cast(ubyte) 'K';
        input6[2] = cast(ubyte) '6';
        input6[3] = cast(ubyte) 'C';
        input6[4 .. 20] = tuple.peerIp6[];
        input6[20 .. 36] = tuple.localIp6[];
        writeU16BE(input6[36 .. 38], tuple.peerPort);
        writeU16BE(input6[38 .. 40], tuple.localPort);
        writeU32BE(input6[40 .. 44], clientIsn);
        input6[44] = cast(ubyte)(epoch5 & 0x1F);
        input6[45] = cast(ubyte)(mssIdx & 0x07);
        mac = sipHash24(input6[], key);
    }
    else
    {
        ubyte[22] input;
        input[0] = cast(ubyte) 'N';
        input[1] = cast(ubyte) 'K';
        input[2] = cast(ubyte) 'S';
        input[3] = cast(ubyte) 'C';
        writeU32BE(input[4 .. 8], tuple.peerIp);
        writeU32BE(input[8 .. 12], tuple.localIp);
        writeU16BE(input[12 .. 14], tuple.peerPort);
        writeU16BE(input[14 .. 16], tuple.localPort);
        writeU32BE(input[16 .. 20], clientIsn);
        input[20] = cast(ubyte)(epoch5 & 0x1F);
        input[21] = cast(ubyte)(mssIdx & 0x07);
        mac = sipHash24(input[], key);
    }
    return (cast(uint)(epoch5 & 0x1F) << 27) | (cast(uint)(mssIdx & 0x07) << 24) | (
            cast(uint) mac & 0x00FF_FFFFU);
}

/// Generates a stateless SYN-cookie ISN from the active policy key at nowMs.
bool generateSynCookie(size_t MaxFlows)(const ref PolicyStateT!MaxFlows policy,
        const FlowTuple tuple, uint clientIsn, ushort mss, ulong nowMs, out uint cookieIsn) pure @safe @nogc nothrow
{
    ushort keyId;
    ubyte[16] key;
    if (!policy.firstActiveKey(nowMs, keyId, key))
        return false;
    immutable ubyte epoch5 = cast(ubyte)((nowMs / SYN_COOKIE_EPOCH_MS) & 0x1F);
    immutable ubyte mssIdx = encodeSynCookieMss(mss);
    cookieIsn = computeSynCookieIsn(tuple, clientIsn, epoch5, mssIdx, key);
    return true;
}

/// Computes a 32-bit RFC 1948 keyed ISN for one 4-tuple at one key epoch
/// (ticket 3d4afcaed1). The high 27 bits come from a SipHash-2-4 MAC over
/// the local address, local port, peer address, peer port, and epoch. The
/// low 5 bits carry the epoch, so predictions expire when the epoch
/// rotates. The result is deterministic per (key, tuple, epoch).
/// Domain-separated: "NKIS" (17B) for IPv4, "NK6I" (41B) for IPv6.
uint computeKeyedIsn(const FlowTuple tuple, ubyte epoch5, const ref ubyte[16] key) pure @safe @nogc nothrow
{
    ulong mac;
    if (tuple.isIpv6)
    {
        ubyte[41] input6;
        input6[0] = cast(ubyte) 'N';
        input6[1] = cast(ubyte) 'K';
        input6[2] = cast(ubyte) '6';
        input6[3] = cast(ubyte) 'I';
        input6[4 .. 20] = tuple.localIp6[];
        input6[20 .. 36] = tuple.peerIp6[];
        writeU16BE(input6[36 .. 38], tuple.localPort);
        writeU16BE(input6[38 .. 40], tuple.peerPort);
        input6[40] = cast(ubyte)(epoch5 & 0x1F);
        mac = sipHash24(input6[], key);
    }
    else
    {
        ubyte[17] input;
        input[0] = cast(ubyte) 'N';
        input[1] = cast(ubyte) 'K';
        input[2] = cast(ubyte) 'I';
        input[3] = cast(ubyte) 'S';
        writeU32BE(input[4 .. 8], tuple.localIp);
        writeU32BE(input[8 .. 12], tuple.peerIp);
        writeU16BE(input[12 .. 14], tuple.localPort);
        writeU16BE(input[14 .. 16], tuple.peerPort);
        input[16] = cast(ubyte)(epoch5 & 0x1F);
        mac = sipHash24(input[], key);
    }
    immutable uint hash = cast(uint)(mac >> 32);
    return (hash & 0xFFFF_FFE0u) | (cast(uint) epoch5 & 0x1Fu);
}

/// Generates an RFC 1948 keyed ISN from the active policy key at nowMs.
/// Returns false when the policy holds no active key (ticket 3d4afcaed1).
bool generateKeyedIsn(size_t MaxFlows)(const ref PolicyStateT!MaxFlows policy,
        const FlowTuple tuple, ulong nowMs, out uint isn) pure @safe @nogc nothrow
{
    ushort keyId;
    ubyte[16] key;
    if (!policy.firstActiveKey(nowMs, keyId, key))
        return false;
    immutable ubyte epoch5 = cast(ubyte)((nowMs / SYN_COOKIE_EPOCH_MS) & 0x1F);
    isn = computeKeyedIsn(tuple, epoch5, key);
    return true;
}

/// Verifies a client ACK's ackNum - 1 against current and prior SYN-cookie epochs
/// across all active non-expired keys.
bool verifySynCookie(size_t MaxFlows)(const ref PolicyStateT!MaxFlows policy,
        const FlowTuple tuple, uint clientIsn, uint cookieIsn, ulong nowMs, out ushort decodedMss) pure @safe @nogc nothrow
{
    immutable ubyte epoch5 = cast(ubyte)((cookieIsn >> 27) & 0x1F);
    immutable ubyte mssIdx = cast(ubyte)((cookieIsn >> 24) & 0x07);
    immutable ubyte curEpoch = cast(ubyte)((nowMs / SYN_COOKIE_EPOCH_MS) & 0x1F);
    immutable bool epochOk = (epoch5 == curEpoch) || (epoch5 == cast(ubyte)((curEpoch - 1) & 0x1F));
    if (!epochOk)
        return false;

    foreach (ref k; policy.keys)
    {
        if (!k.active || (k.expiresMs != 0 && nowMs >= k.expiresMs))
            continue;
        immutable uint want = computeSynCookieIsn(tuple, clientIsn, epoch5, mssIdx, k.key);
        if (ctEq64(want, cookieIsn))
        {
            decodedMss = decodeSynCookieMss(mssIdx);
            return true;
        }
    }
    return false;
}

// -- TCP Fast Open server cookies (ticket 2fea09befc, RFC 7413) ----------

/// RFC 7413 section 4.1.1 grants cookie byte counts of 0, or 4 to 16 with
/// an even option Length. A client may truncate the cookie to the nearest
/// 32 bits, so a SYN carries 4 or 8 bytes. NetKraft issues the 8-byte
/// size that Linux names TCP_FASTOPEN_COOKIE_SIZE.
enum size_t TFO_COOKIE_SIZE = 8;

/// Cookie epoch, the secret-rotation window. The cookie carries the
/// 5-bit epoch. Verification accepts the current epoch and the previous
/// one, so an issued cookie stays usable for one to two windows and
/// dies with the rotation, like the SYN cookie epoch (ticket 3d4afcaed1).
enum ulong TFO_COOKIE_EPOCH_MS = 64_000UL;

/// Built-in secret for stacks with no installed policy key. RFC 7413
/// section 5.4.1 asks for a secret the attacker does not know, so real
/// deployments install a policy key. While the classifier holds one,
/// cookie generation and verification use that key. This fixed value
/// keeps keyless host gates and trace replay byte-deterministic, the
/// same role the legacy ISN counter step plays in keyedIss.
enum ubyte[16] TFO_DEFAULT_SECRET = [
        0x46, 0x3a, 0x91, 0x2c, 0x8d, 0x57, 0xbe, 0x04, 0xa2, 0x66, 0x1f, 0x73,
        0xcb, 0x90, 0x5e, 0xd8
    ];

/// Computes the 64-bit Fast Open cookie for one peer address at one key
/// epoch. Domain-separated: `"NKTF"` (11 B) for IPv4, `"NK6T"` (23 B)
/// for IPv6. The cookie binds the peer address, the listener port, and
/// the epoch (RFC 7413 section 5.4.1). The high 5 bits carry the epoch.
/// The low 59 bits carry the SipHash-2-4 MAC.
ulong computeTfoCookie(const FlowTuple tuple, ubyte epoch5, const ref ubyte[16] key) pure @nogc nothrow
{
    ulong mac;
    if (tuple.isIpv6)
    {
        ubyte[23] input6;
        input6[0] = cast(ubyte) 'N';
        input6[1] = cast(ubyte) 'K';
        input6[2] = cast(ubyte) '6';
        input6[3] = cast(ubyte) 'T';
        input6[4 .. 20] = tuple.peerIp6[];
        writeU16BE(input6[20 .. 22], tuple.localPort);
        input6[22] = cast(ubyte)(epoch5 & 0x1F);
        mac = sipHash24(input6[], key);
    }
    else
    {
        ubyte[11] input;
        input[0] = cast(ubyte) 'N';
        input[1] = cast(ubyte) 'K';
        input[2] = cast(ubyte) 'T';
        input[3] = cast(ubyte) 'F';
        writeU32BE(input[4 .. 8], tuple.peerIp);
        writeU16BE(input[8 .. 10], tuple.localPort);
        input[10] = cast(ubyte)(epoch5 & 0x1F);
        mac = sipHash24(input[], key);
    }
    return (cast(ulong)(epoch5 & 0x1F) << 59) | (mac & 0x07FF_FFFF_FFFF_FFFFUL);
}

/// Writes a cookie as wire octets: the 8-byte option value, big-endian
/// first octet like every other multi-octet field in this stack.
void tfoCookieToBytes(ulong cookie, ref ubyte[TFO_COOKIE_SIZE] outBytes) pure @nogc nothrow
{
    writeU64BE(outBytes[0 .. 8], cookie);
}

/// The current cookie epoch at nowMs.
ubyte tfoCookieEpoch(ulong nowMs) pure @nogc nothrow
{
    return cast(ubyte)((nowMs / TFO_COOKIE_EPOCH_MS) & 0x1F);
}

/// Generates a Fast Open cookie for one peer at nowMs. The policy's
/// preferred active key is the secret. With no active key the built-in
/// default secret stands in.
ulong generateTfoCookie(size_t MaxFlows)(const ref PolicyStateT!MaxFlows policy,
        const FlowTuple tuple, ulong nowMs) pure @safe @nogc nothrow
{
    ubyte[16] key = TFO_DEFAULT_SECRET;
    ushort keyId;
    ubyte[16] policyKey;
    if (policy.firstActiveKey(nowMs, keyId, policyKey))
        key = policyKey;
    return computeTfoCookie(tuple, tfoCookieEpoch(nowMs), key);
}

/// Generates a Fast Open cookie with the built-in default secret. A
/// shard with no installed policy calls this, so the server stage
/// serves cookies with zero configuration (ticket 2fea09befc).
ulong generateTfoCookieDefault(const FlowTuple tuple, ulong nowMs) pure @nogc nothrow
{
    immutable ubyte[16] def = TFO_DEFAULT_SECRET;
    return computeTfoCookie(tuple, tfoCookieEpoch(nowMs), def);
}

/// Reads the wire octets of a received cookie into the 64-bit form. A
/// 4-byte truncated cookie lands in the high four octets, matching the
/// client's truncation to the nearest 32 bits (RFC 7413 section 4.1.1).
ulong tfoCookieFromBytes(const(ubyte)[] wire) pure @nogc nothrow
{
    ubyte[8] padded = 0;
    immutable size_t n = wire.length < 8 ? wire.length : 8;
    padded[0 .. n] = wire[0 .. n];
    return readU64BE(padded[]);
}

/// Verifies a received cookie for one peer at nowMs. A 4-byte
/// truncated cookie must match the high 32 bits of the current or the
/// previous epoch. Accepting the previous epoch keeps a cookie issued
/// just before a rotation usable, exactly like verifySynCookie.
bool verifyTfoCookie(size_t MaxFlows)(const ref PolicyStateT!MaxFlows policy,
        const FlowTuple tuple, ulong cookie, size_t wireLen, ulong nowMs) pure @safe @nogc nothrow
{
    immutable ubyte epoch5 = cast(ubyte)((cookie >> 59) & 0x1F);
    immutable ubyte curEpoch = tfoCookieEpoch(nowMs);
    immutable bool epochOk = (epoch5 == curEpoch) || (epoch5 == cast(ubyte)((curEpoch - 1) & 0x1F));
    if (!epochOk)
        return false;
    // Only the full 8-byte and the 32-bit-truncated sizes are valid
    // (RFC 7413 section 4.1.1: truncation rounds to 32 bits).
    if (wireLen != 4 && wireLen != 8)
        return false;
    immutable ulong mask = wireLen == 4 ? 0xFFFF_FFFF_0000_0000UL : 0xFFFF_FFFF_FFFF_FFFFUL;
    immutable ulong want = cookie & mask;
    bool hasKey = false;
    foreach (ref k; policy.keys)
    {
        if (!k.active || (k.expiresMs != 0 && nowMs >= k.expiresMs))
            continue;
        hasKey = true;
        if (ctEq64(computeTfoCookie(tuple, epoch5, k.key) & mask, want))
            return true;
    }
    if (hasKey)
        return false;
    // No active key: the generator used the default secret, so the
    // verifier checks the same secret.
    immutable ubyte[16] def = TFO_DEFAULT_SECRET;
    return ctEq64(computeTfoCookie(tuple, epoch5, def) & mask, want);
}

/// Verifies with the built-in default secret. A shard with no installed
/// policy calls this.
bool verifyTfoCookieDefault(const FlowTuple tuple, ulong cookie, size_t wireLen, ulong nowMs) pure @nogc nothrow
{
    immutable ubyte epoch5 = cast(ubyte)((cookie >> 59) & 0x1F);
    immutable ubyte curEpoch = tfoCookieEpoch(nowMs);
    immutable bool epochOk = (epoch5 == curEpoch) || (epoch5 == cast(ubyte)((curEpoch - 1) & 0x1F));
    if (!epochOk)
        return false;
    if (wireLen != 4 && wireLen != 8)
        return false;
    immutable ulong mask = wireLen == 4 ? 0xFFFF_FFFF_0000_0000UL : 0xFFFF_FFFF_FFFF_FFFFUL;
    immutable ubyte[16] def = TFO_DEFAULT_SECRET;
    return ctEq64(computeTfoCookie(tuple, epoch5, def) & mask, cookie & mask);
}

private ushort parseSynMssOption(const(ubyte)[] opts) pure @safe @nogc nothrow
{
    size_t i = 0;
    while (i < opts.length)
    {
        immutable ubyte kind = opts[i];
        if (kind == 0)
            break;
        if (kind == 1)
        {
            i += 1;
            continue;
        }
        if (i + 1 >= opts.length)
            break;
        immutable ubyte optLen = opts[i + 1];
        if (optLen < 2 || i + optLen > opts.length)
            break;
        if (kind == 2 && optLen == 4)
        {
            ushort mss;
            readU16BE(opts[i + 2 .. i + 4], mss);
            return mss;
        }
        i += optLen;
    }
    return 1460;
}

/// Builds a 58-byte stateless Ethernet/IPv4/TCP SYN-ACK cookie frame for synFrame.
/// Returns 58 on success, or 0 if the packet is invalid or no active key exists.
size_t buildStatelessSynCookieFrame(size_t MaxFlows)(ref PolicyStateT!MaxFlows policy,
        const(ubyte)[] synFrame, ulong nowMs, ubyte[] outBuf) @safe @nogc nothrow
{
    if (outBuf.length < SYN_COOKIE_FRAME_LEN
            || synFrame.length < ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN)
        return 0;

    PacketSlice ps = PacketSlice(synFrame);
    EthHeader eth;
    Ipv4Header ip;
    if (!parseEthHeader(ps, eth) || eth.etherType() != ETH_P_IP)
        return 0;
    if (!parseIpv4Header(ps, ip) || !ip.isValid() || ip.protocol != IPPROTO_TCP)
        return 0;
    if (ip.fragOffset() != 0 || ip.moreFragments())
        return 0;
    if (isZeroIp(ip.srcAddr) || isBroadcastIp(ip.srcAddr) || isMulticastIp(ip.srcAddr))
        return 0;
    if (isZeroIp(ip.dstAddr) || isBroadcastIp(ip.dstAddr) || isMulticastIp(ip.dstAddr))
        return 0;

    immutable size_t ihlBytes = ip.headerLength();
    if (ETH_HLEN + ihlBytes > synFrame.length
            || !verifyChecksum(synFrame[ETH_HLEN .. ETH_HLEN + ihlBytes]))
        return 0;
    if (ihlBytes > IPV4_HLEN_MIN)
    {
        const(ubyte)[] skipOpts;
        if (!ps.take(ihlBytes - IPV4_HLEN_MIN, skipOpts))
            return 0;
    }

    TcpHeader th;
    if (!parseTcpHeader(ps, th) || !th.isValid())
        return 0;
    if (!th.isSyn() || th.isAck() || th.isRst() || th.isFin())
        return 0;

    ushort synMss = 1460;
    immutable size_t tcpHdrLen = th.headerLength();
    if (tcpHdrLen > TCP_HLEN_MIN)
    {
        immutable size_t optBytes = tcpHdrLen - TCP_HLEN_MIN;
        const(ubyte)[] tcpOpts;
        if (ps.peek(optBytes, tcpOpts))
            synMss = parseSynMssOption(tcpOpts);
    }

    auto tuple = FlowTuple.fromBytes(ip.dstAddr, th.dstPort(), ip.srcAddr,
            th.srcPort(), IPPROTO_TCP);
    uint cookieIsn;
    if (!generateSynCookie(policy, tuple, th.seqNum(), synMss, nowMs, cookieIsn))
        return 0;

    immutable ushort chosenMss = decodeSynCookieMss(encodeSynCookieMss(synMss));

    EthHeader ethOut;
    ethOut.dstMac = eth.srcMac;
    ethOut.srcMac = eth.dstMac;
    ethOut.etherType(ETH_P_IP);
    auto es = MutPacketSlice(outBuf[0 .. ETH_HLEN]);
    if (!writeEthHeader(es, ethOut))
        return 0;

    immutable ushort ipTotal = cast(ushort)(IPV4_HLEN_MIN + TCP_HLEN_MIN + 4);
    Ipv4Header ipOut;
    ipOut.setVersionIhl(4, 5);
    ipOut.totalLength(ipTotal);
    ipOut.ttl = 64;
    ipOut.protocol = IPPROTO_TCP;
    ipOut.srcAddr = ip.dstAddr;
    ipOut.dstAddr = ip.srcAddr;
    auto is_ = MutPacketSlice(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    if (!writeIpv4Header(is_, ipOut))
        return 0;
    immutable ushort ipSum = internetChecksum(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    writeU16BE(outBuf[ETH_HLEN + 10 .. ETH_HLEN + 12], ipSum);

    TcpHeader thOut;
    thOut.srcPort(th.dstPort());
    thOut.dstPort(th.srcPort());
    thOut.seqNum(cookieIsn);
    thOut.ackNum(th.seqNum() + 1U);
    thOut.setDataOffset(6);
    thOut.flags = TCP_SYN | TCP_ACK;
    thOut.window(65_535);
    auto ts = MutPacketSlice(
            outBuf[ETH_HLEN + IPV4_HLEN_MIN .. ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN]);
    if (!writeTcpHeader(ts, thOut))
        return 0;

    immutable size_t optOff = ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN;
    outBuf[optOff] = 2;
    outBuf[optOff + 1] = 4;
    writeU16BE(outBuf[optOff + 2 .. optOff + 4], chosenMss);

    immutable ushort tcpSum = transportChecksum(ipOut.srcAddr, ipOut.dstAddr,
            IPPROTO_TCP, outBuf[ETH_HLEN + IPV4_HLEN_MIN .. SYN_COOKIE_FRAME_LEN]);
    writeU16BE(outBuf[ETH_HLEN + IPV4_HLEN_MIN + 16 .. ETH_HLEN + IPV4_HLEN_MIN + 18], tcpSum);

    policy.stats.synCookieSent += 1;
    return SYN_COOKIE_FRAME_LEN;
}

/// Computes the 64-bit SipHash-2-4 MAC for an IP-invariant QUIC DCID tier tag.
ulong computeQuicDcidMac(ubyte ver, ubyte tier, ushort keyId, uint nonce, const ref ubyte[16] key) pure @safe @nogc nothrow
{
    ubyte[12] input;
    input[0] = cast(ubyte) 'N';
    input[1] = cast(ubyte) 'K';
    input[2] = cast(ubyte) 'Q';
    input[3] = cast(ubyte) '1';
    input[4] = ver;
    input[5] = tier;
    writeU16BE(input[6 .. 8], keyId);
    writeU32BE(input[8 .. 12], nonce);
    return sipHash24(input[], key);
}

/// Encodes a 16-byte authenticated QUIC DCID tag invariant to client IP/port roaming.
bool writeQuicDcidTag(ubyte[] outBuf, ClassifyVerdict tier, ushort keyId,
        uint nonce, const ref ubyte[16] key) pure @safe @nogc nothrow
{
    if (outBuf.length < QUIC_DCID_LEN || tier < ClassifyVerdict.control || tier > ClassifyVerdict
            .low)
        return false;
    outBuf[0] = QUIC_DCID_TAG_VERSION;
    outBuf[1] = cast(ubyte) tier;
    writeU16BE(outBuf[2 .. 4], keyId);
    writeU32BE(outBuf[4 .. 8], nonce);
    immutable ulong mac = computeQuicDcidMac(QUIC_DCID_TAG_VERSION,
            cast(ubyte) tier, keyId, nonce, key);
    writeU64BE(outBuf[8 .. 16], mac);
    return true;
}

/// Verifies a server-issued 16-byte QUIC short-header DCID tier tag.
bool verifyQuicDcidTag(size_t MaxFlows)(const ref PolicyStateT!MaxFlows policy,
        const(ubyte)[] dcid, ulong nowMs, out ClassifyVerdict tier) pure @safe @nogc nothrow
{
    if (dcid.length < QUIC_DCID_LEN || dcid[0] != QUIC_DCID_TAG_VERSION)
        return false;
    immutable ubyte tierRaw = dcid[1];
    if (tierRaw < ClassifyVerdict.control || tierRaw > ClassifyVerdict.low)
        return false;
    ushort keyId;
    uint nonce;
    readU16BE(dcid[2 .. 4], keyId);
    readU32BE(dcid[4 .. 8], nonce);
    immutable ulong macGot = readU64BE(dcid[8 .. 16]);
    ubyte[16] key;
    if (!policy.findActiveKey(keyId, nowMs, key))
        return false;
    immutable ulong macWant = computeQuicDcidMac(dcid[0], tierRaw, keyId, nonce, key);
    if (!ctEq64(macGot, macWant))
        return false;
    tier = cast(ClassifyVerdict) tierRaw;
    return true;
}

/// Computes the 64-bit MAC for a stateless QUIC Retry validation token.
ulong computeQuicRetryTokenMac(const FlowTuple tuple, const(ubyte)[] dcid,
        ushort keyId, uint tsSec, const ref ubyte[16] key) pure @safe @nogc nothrow
{
    immutable size_t dlen = dcid.length > 20 ? 20 : dcid.length;
    if (tuple.isIpv6)
    {
        ubyte[67] input6;
        input6[0] = cast(ubyte) 'N';
        input6[1] = cast(ubyte) 'K';
        input6[2] = cast(ubyte) 'Q';
        input6[3] = cast(ubyte) '6';
        input6[4 .. 20] = tuple.peerIp6[];
        input6[20 .. 36] = tuple.localIp6[];
        writeU16BE(input6[36 .. 38], tuple.peerPort);
        writeU16BE(input6[38 .. 40], tuple.localPort);
        writeU16BE(input6[40 .. 42], keyId);
        writeU32BE(input6[42 .. 46], tsSec);
        input6[46] = cast(ubyte) dlen;
        foreach (i; 0 .. dlen)
            input6[47 + i] = dcid[i];
        return sipHash24(input6[0 .. 47 + dlen], key);
    }
    ubyte[44] input;
    input[0] = cast(ubyte) 'N';
    input[1] = cast(ubyte) 'K';
    input[2] = cast(ubyte) 'Q';
    input[3] = cast(ubyte) 'R';
    writeU32BE(input[4 .. 8], tuple.peerIp);
    writeU32BE(input[8 .. 12], tuple.localIp);
    writeU16BE(input[12 .. 14], tuple.peerPort);
    writeU16BE(input[14 .. 16], tuple.localPort);
    writeU16BE(input[16 .. 18], keyId);
    writeU32BE(input[18 .. 22], tsSec);
    input[22] = cast(ubyte) dlen;
    foreach (i; 0 .. dlen)
        input[23 + i] = dcid[i];
    return sipHash24(input[0 .. 23 + dlen], key);
}

/// Writes a 16-byte stateless QUIC Retry token bound to tuple and DCID.
bool writeQuicRetryToken(ubyte[] outBuf, const FlowTuple tuple,
        const(ubyte)[] dcid, ushort keyId, uint tsSec, const ref ubyte[16] key) pure @safe @nogc nothrow
{
    if (outBuf.length < QUIC_RETRY_TOKEN_LEN)
        return false;
    outBuf[0] = QUIC_RETRY_TOKEN_VERSION;
    writeU16BE(outBuf[1 .. 3], keyId);
    writeU32BE(outBuf[3 .. 7], tsSec);
    outBuf[7] = 0;
    immutable ulong mac = computeQuicRetryTokenMac(tuple, dcid, keyId, tsSec, key);
    writeU64BE(outBuf[8 .. 16], mac);
    return true;
}

/// Verifies a 16-byte QUIC Retry token from a client Initial packet.
bool verifyQuicRetryToken(size_t MaxFlows)(const ref PolicyStateT!MaxFlows policy,
        const FlowTuple tuple, const(ubyte)[] dcid, const(ubyte)[] token, ulong nowMs) pure @safe @nogc nothrow
{
    if (token.length < QUIC_RETRY_TOKEN_LEN || token[0] != QUIC_RETRY_TOKEN_VERSION)
        return false;
    ushort keyId;
    uint tsSec;
    readU16BE(token[1 .. 3], keyId);
    readU32BE(token[3 .. 7], tsSec);
    immutable ulong macGot = readU64BE(token[8 .. 16]);

    immutable uint nowSec = cast(uint)(nowMs / 1000UL);
    immutable bool tsOk = (tsSec <= nowSec && (nowSec - tsSec) <= policy.replayWindowSec)
        || (tsSec > nowSec && (tsSec - nowSec) <= policy.maxFutureSkewSec);
    if (!tsOk)
        return false;

    ubyte[16] key;
    if (!policy.findActiveKey(keyId, nowMs, key))
        return false;
    immutable ulong macWant = computeQuicRetryTokenMac(tuple, dcid, keyId, tsSec, key);
    return ctEq64(macGot, macWant);
}

private bool readQuicVarInt(ref PacketSlice ps, out ulong val) pure @safe @nogc nothrow
{
    ubyte first;
    if (!ps.takeU8(first))
        return false;
    immutable ubyte prefix = cast(ubyte)(first >> 6);
    val = first & 0x3F;
    if (prefix == 0)
        return true;
    if (prefix == 1)
    {
        ubyte b1;
        if (!ps.takeU8(b1))
            return false;
        val = (val << 8) | b1;
        return true;
    }
    immutable size_t extra = prefix == 2 ? 3 : 7;
    const(ubyte)[] rest;
    if (!ps.take(extra, rest))
        return false;
    foreach (b; rest)
        val = (val << 8) | b;
    return true;
}

/// Parses QUIC Long Header Initial fields from UDP payload prefix.
bool parseQuicInitialPrefix(const(ubyte)[] payload, out uint quicVersion,
        out const(ubyte)[] dcid, out const(ubyte)[] scid, out const(ubyte)[] token) pure @safe @nogc nothrow
{
    if (payload.length < 7)
        return false;
    if ((payload[0] & 0xF0) != 0xC0)
        return false;

    PacketSlice ps = PacketSlice(payload[1 .. $]);
    if (!ps.takeU32BE(quicVersion) || quicVersion == 0)
        return false;

    ubyte dcidLen;
    if (!ps.takeU8(dcidLen) || dcidLen > 20 || !ps.take(dcidLen, dcid))
        return false;

    ubyte scidLen;
    if (!ps.takeU8(scidLen) || scidLen > 20 || !ps.take(scidLen, scid))
        return false;

    ulong tokLen;
    if (!readQuicVarInt(ps, tokLen) || tokLen > ps.remaining())
        return false;
    if (tokLen == 0)
    {
        token = payload[0 .. 0];
        return true;
    }
    return ps.take(cast(size_t) tokLen, token);
}

/// Normative QUIC versions and Retry Integrity Tag constants (RFC 9001 §5.8, RFC 9369 §3.3.3).
enum uint QUIC_VERSION_1 = 0x0000_0001u;
enum uint QUIC_VERSION_2 = 0x6b33_43cfu;

private immutable ubyte[16] QUIC_V1_RETRY_KEY = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54,
    0xe3, 0x68, 0xc8, 0x4e,
];
private immutable ubyte[12] QUIC_V1_RETRY_NONCE = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

private immutable ubyte[16] QUIC_V2_RETRY_KEY = [
    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce,
    0xad, 0x7c, 0xcc, 0x92,
];
private immutable ubyte[12] QUIC_V2_RETRY_NONCE = [
    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
];

private immutable ubyte[256] AES_SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
    0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
    0xb0, 0x54, 0xbb, 0x16,
];

private ubyte aesXtime(ubyte a) pure @safe @nogc nothrow
{
    return cast(ubyte)((a << 1) ^ ((a & 0x80) ? 0x1b : 0x00));
}

/// FIPS 197 AES-128 single-block encryption (used at CTFE for Retry tag constants).
private ubyte[16] aes128EncryptBlock(const ubyte[16] key, const ubyte[16] input) pure @safe @nogc nothrow
{
    ubyte[176] rk;
    rk[0 .. 16] = key[];
    ubyte rcon = 1;
    for (size_t off = 16; off < 176; off += 4)
    {
        ubyte[4] tmp = rk[off - 4 .. off];
        if ((off & 15) == 0)
        {
            immutable ubyte t = tmp[0];
            tmp[0] = cast(ubyte)(AES_SBOX[tmp[1]] ^ rcon);
            tmp[1] = AES_SBOX[tmp[2]];
            tmp[2] = AES_SBOX[tmp[3]];
            tmp[3] = AES_SBOX[t];
            rcon = aesXtime(rcon);
        }
        foreach (i; 0 .. 4)
            rk[off + i] = cast(ubyte)(rk[off - 16 + i] ^ tmp[i]);
    }

    ubyte[16] s;
    s[] = input[];
    foreach (i; 0 .. 16)
        s[i] ^= rk[i];

    foreach (round; 1 .. 11)
    {
        // SubBytes
        foreach (i; 0 .. 16)
            s[i] = AES_SBOX[s[i]];

        // ShiftRows
        ubyte t1 = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t1;
        ubyte t2 = s[2];
        s[2] = s[10];
        s[10] = t2;
        ubyte t6 = s[6];
        s[6] = s[14];
        s[14] = t6;
        ubyte t15 = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t15;

        // MixColumns (rounds 1..9)
        if (round < 10)
        {
            for (size_t c = 0; c < 16; c += 4)
            {
                immutable ubyte a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3];
                immutable ubyte xr = cast(ubyte)(a0 ^ a1 ^ a2 ^ a3);
                s[c] ^= cast(ubyte)(xr ^ aesXtime(cast(ubyte)(a0 ^ a1)));
                s[c + 1] ^= cast(ubyte)(xr ^ aesXtime(cast(ubyte)(a1 ^ a2)));
                s[c + 2] ^= cast(ubyte)(xr ^ aesXtime(cast(ubyte)(a2 ^ a3)));
                s[c + 3] ^= cast(ubyte)(xr ^ aesXtime(cast(ubyte)(a3 ^ a0)));
            }
        }

        // AddRoundKey
        immutable size_t rOff = round * 16;
        foreach (i; 0 .. 16)
            s[i] ^= rk[rOff + i];
    }
    return s;
}

/// NIST SP 800-38D GF(2^128) multiplication (Algorithm 1, R = 0xE1 << 120).
private ubyte[16] gf128Mul(const ref ubyte[16] x, const ref ubyte[16] y) pure @safe @nogc nothrow
{
    ubyte[16] z = 0;
    ubyte[16] v = y;
    foreach (i; 0 .. 128)
    {
        if ((x[i >> 3] & (0x80u >> (i & 7))) != 0)
        {
            foreach (j; 0 .. 16)
                z[j] ^= v[j];
        }
        immutable bool lsb = (v[15] & 1) != 0;
        for (size_t j = 15; j > 0; j--)
            v[j] = cast(ubyte)((v[j] >> 1) | ((v[j - 1] & 1) << 7));
        v[0] >>= 1;
        if (lsb)
            v[0] ^= 0xE1;
    }
    return z;
}

private ubyte[16] makeGcmCounter1(const ref ubyte[12] nonce) pure @safe @nogc nothrow
{
    ubyte[16] j0;
    j0[0 .. 12] = nonce[];
    j0[12] = 0;
    j0[13] = 0;
    j0[14] = 0;
    j0[15] = 1;
    return j0;
}

private enum ubyte[16] ZERO_BLOCK_16 = 0;
private enum ubyte[16] QUIC_V1_RETRY_H = aes128EncryptBlock(QUIC_V1_RETRY_KEY, ZERO_BLOCK_16);
private enum ubyte[16] QUIC_V1_RETRY_S = aes128EncryptBlock(QUIC_V1_RETRY_KEY,
            makeGcmCounter1(QUIC_V1_RETRY_NONCE));
private enum ubyte[16] QUIC_V2_RETRY_H = aes128EncryptBlock(QUIC_V2_RETRY_KEY, ZERO_BLOCK_16);
private enum ubyte[16] QUIC_V2_RETRY_S = aes128EncryptBlock(QUIC_V2_RETRY_KEY,
            makeGcmCounter1(QUIC_V2_RETRY_NONCE));

private void ghashUpdateBlock(ref ubyte[16] acc, const ref ubyte[16] h, const ref ubyte[16] block) pure @safe @nogc nothrow
{
    foreach (i; 0 .. 16)
        acc[i] ^= block[i];
    acc = gf128Mul(acc, h);
}

/// Computes the 16-byte RFC 9001 §5.8 (QUIC v1) / RFC 9369 §3.3.3 (QUIC v2)
/// AEAD_AES_128_GCM Retry Integrity Tag over the Retry Pseudo-Packet.
void computeQuicRetryIntegrityTag(uint quicVersion, const(ubyte)[] origDcid,
        const(ubyte)[] retryBodyWithoutTag, out ubyte[16] tagOut) pure @safe @nogc nothrow
{
    immutable ubyte[16] h = (quicVersion == QUIC_VERSION_2) ? QUIC_V2_RETRY_H : QUIC_V1_RETRY_H;
    immutable ubyte[16] s = (quicVersion == QUIC_VERSION_2) ? QUIC_V2_RETRY_S : QUIC_V1_RETRY_S;

    ubyte[16] acc = 0;
    ubyte[16] blk = 0;
    size_t bpos = 0;
    ulong aadBytes = 0;

    void feedByte(ubyte b) pure @safe @nogc nothrow
    {
        blk[bpos++] = b;
        aadBytes++;
        if (bpos == 16)
        {
            ghashUpdateBlock(acc, h, blk);
            blk = 0;
            bpos = 0;
        }
    }

    feedByte(cast(ubyte) origDcid.length);
    foreach (b; origDcid)
        feedByte(b);
    foreach (b; retryBodyWithoutTag)
        feedByte(b);
    if (bpos > 0)
        ghashUpdateBlock(acc, h, blk);

    ubyte[16] lenBlk = 0;
    writeU64BE(lenBlk[0 .. 8], aadBytes * 8UL);
    ghashUpdateBlock(acc, h, lenBlk);

    foreach (i; 0 .. 16)
        tagOut[i] = cast(ubyte)(acc[i] ^ s[i]);
}

/// Builds a stateless QUIC Retry Ethernet frame for a tokenless QUIC Initial.
/// Enforces the RFC 9000 §8.1 / §14.1 1200-byte minimum Initial datagram size.
/// Appends the RFC 9001 §5.8 (v1) / RFC 9369 §3.3.3 (v2) AEAD_AES_128_GCM
/// Retry Integrity Tag.
/// Fits within 96 bytes for client SCIDs up to 11 bytes so txImmediate applies.
size_t buildStatelessQuicRetryFrame(size_t MaxFlows)(ref PolicyStateT!MaxFlows policy,
        const(ubyte)[] initFrame, ulong nowMs, ubyte[] outBuf, size_t totalWireLen = 0) @safe @nogc nothrow
{
    if (initFrame.length < ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN + 7)
        return 0;

    PacketSlice ps = PacketSlice(initFrame);
    EthHeader eth;
    Ipv4Header ip;
    if (!parseEthHeader(ps, eth) || eth.etherType() != ETH_P_IP)
        return 0;
    if (!parseIpv4Header(ps, ip) || !ip.isValid() || ip.protocol != IPPROTO_UDP)
        return 0;
    if (ip.fragOffset() != 0 || ip.moreFragments())
        return 0;
    if (isZeroIp(ip.srcAddr) || isBroadcastIp(ip.srcAddr) || isMulticastIp(ip.srcAddr))
        return 0;
    if (isZeroIp(ip.dstAddr) || isBroadcastIp(ip.dstAddr) || isMulticastIp(ip.dstAddr))
        return 0;

    immutable size_t ihlBytes = ip.headerLength();
    if (ETH_HLEN + ihlBytes > initFrame.length
            || !verifyChecksum(initFrame[ETH_HLEN .. ETH_HLEN + ihlBytes]))
        return 0;
    if (ihlBytes > IPV4_HLEN_MIN)
    {
        const(ubyte)[] skipOpts;
        if (!ps.take(ihlBytes - IPV4_HLEN_MIN, skipOpts))
            return 0;
    }

    UdpHeader uh;
    if (!parseUdpHeader(ps, uh) || !uh.isValid())
        return 0;
    if (policy.quicPort != 0 && uh.dstPort() != policy.quicPort)
        return 0;

    // Clamp the UDP payload view to the UDP length and reject a length
    // past the IPv4 payload end. Padding past the UDP length is not QUIC
    // payload. [Ticket 56ec4bfb84]
    immutable size_t initIpTotal = ip.totalLength();
    immutable ushort initUdpLen = uh.length();
    immutable size_t wireLen = totalWireLen > 0 ? totalWireLen : initFrame.length;
    if (initIpTotal < ihlBytes || initUdpLen > initIpTotal - ihlBytes)
        return 0;
    if (initUdpLen < UDP_HLEN + 1200)
        return 0;
    immutable size_t initUdpEnd = ETH_HLEN + ihlBytes + initUdpLen;
    if (wireLen < initUdpEnd)
        return 0;
    immutable size_t initViewEnd = initUdpEnd < initFrame.length ? initUdpEnd : initFrame.length;
    const(ubyte)[] udpPayload = initFrame[ETH_HLEN + ihlBytes + UDP_HLEN .. initViewEnd];
    uint ver;
    const(ubyte)[] origDcid;
    const(ubyte)[] clientScid;
    const(ubyte)[] existingTok;
    if (!parseQuicInitialPrefix(udpPayload, ver, origDcid, clientScid, existingTok))
        return 0;
    // Never emit a Retry loop for packets that already carry a token.
    if (existingTok.length > 0)
        return 0;

    ubyte[20] clientScidCopy;
    immutable size_t clientScidLen = clientScid.length;
    foreach (i; 0 .. clientScidLen)
        clientScidCopy[i] = clientScid[i];
    ubyte[20] origDcidCopy;
    immutable size_t origDcidLen = origDcid.length;
    foreach (i; 0 .. origDcidLen)
        origDcidCopy[i] = origDcid[i];

    static immutable ubyte[QUIC_RETRY_SCID_LEN] serverScid = [
        cast(ubyte) 'N', cast(ubyte) 'K', cast(ubyte) 'R', cast(ubyte) '1',
    ];
    ushort keyId;
    ubyte[16] key;
    if (!policy.firstActiveKey(nowMs, keyId, key))
        return 0;

    immutable size_t retryPayloadLen = 1 + 4 + 1 + clientScidLen + 1
        + QUIC_RETRY_SCID_LEN + QUIC_RETRY_TOKEN_LEN + QUIC_RETRY_TAG_LEN;
    immutable size_t udpLen = UDP_HLEN + retryPayloadLen;
    immutable size_t ipTotal = IPV4_HLEN_MIN + udpLen;
    immutable size_t total = ETH_HLEN + ipTotal;
    if (outBuf.length < total)
        return 0;

    auto tuple = FlowTuple.fromBytes(ip.dstAddr, uh.dstPort(), ip.srcAddr,
            uh.srcPort(), IPPROTO_UDP);
    ubyte[QUIC_RETRY_TOKEN_LEN] retryTok;
    if (!writeQuicRetryToken(retryTok[], tuple, serverScid[], keyId,
            cast(uint)(nowMs / 1000UL), key))
        return 0;

    EthHeader ethOut;
    ethOut.dstMac = eth.srcMac;
    ethOut.srcMac = eth.dstMac;
    ethOut.etherType(ETH_P_IP);
    auto es = MutPacketSlice(outBuf[0 .. ETH_HLEN]);
    if (!writeEthHeader(es, ethOut))
        return 0;

    Ipv4Header ipOut;
    ipOut.setVersionIhl(4, 5);
    ipOut.totalLength(cast(ushort) ipTotal);
    ipOut.ttl = 64;
    ipOut.protocol = IPPROTO_UDP;
    ipOut.srcAddr = ip.dstAddr;
    ipOut.dstAddr = ip.srcAddr;
    auto is_ = MutPacketSlice(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    if (!writeIpv4Header(is_, ipOut))
        return 0;
    writeU16BE(outBuf[ETH_HLEN + 10 .. ETH_HLEN + 12],
            internetChecksum(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));

    UdpHeader uhOut;
    uhOut.srcPort(uh.dstPort());
    uhOut.dstPort(uh.srcPort());
    uhOut.length(cast(ushort) udpLen);
    uhOut.checksum(0);
    auto us = MutPacketSlice(outBuf[ETH_HLEN + IPV4_HLEN_MIN .. ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN]);
    if (!writeUdpHeader(us, uhOut))
        return 0;

    immutable size_t qOff = ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN;
    size_t pos = qOff;
    outBuf[pos++] = (ver == QUIC_VERSION_2) ? 0xC0 : 0xF0; // Long Header Retry (v1 type=3, v2 type=0)
    writeU32BE(outBuf[pos .. pos + 4], ver);
    pos += 4;
    outBuf[pos++] = cast(ubyte) clientScidLen;
    foreach (i; 0 .. clientScidLen)
        outBuf[pos++] = clientScidCopy[i];
    outBuf[pos++] = cast(ubyte) QUIC_RETRY_SCID_LEN;
    foreach (b; serverScid)
        outBuf[pos++] = b;
    foreach (b; retryTok)
        outBuf[pos++] = b;

    // 16-byte RFC 9001 §5.8 (v1) / RFC 9369 §3.3.3 (v2) AEAD_AES_128_GCM Retry Integrity Tag.
    immutable size_t bodyEnd = pos;
    ubyte[QUIC_RETRY_TAG_LEN] retryTag;
    computeQuicRetryIntegrityTag(ver, origDcidCopy[0 .. origDcidLen],
            outBuf[qOff .. bodyEnd], retryTag);
    foreach (b; retryTag)
        outBuf[pos++] = b;
    assert(pos == total);

    ushort udpSum = transportChecksum(ipOut.srcAddr, ipOut.dstAddr,
            IPPROTO_UDP, outBuf[ETH_HLEN + IPV4_HLEN_MIN .. total]);
    if (udpSum == 0)
        udpSum = 0xFFFF;
    writeU16BE(outBuf[ETH_HLEN + IPV4_HLEN_MIN + 6 .. ETH_HLEN + IPV4_HLEN_MIN + 8], udpSum);

    policy.stats.quicRetrySent += 1;
    return total;
}

/// Classifies an inbound Ethernet frame from its prefix slice headView and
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
    if (et == ETH_P_IPV6)
        return classifyIpv6Packet(policy, ps, headView, totalLen, nowMs);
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
        if (ps.peekU8(icmpType) && (icmpType == ICMP_DEST_UNREACH || icmpType == ICMP_TIME_EXCEEDED))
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
        if (policy.synCookieEnabled && policy.loadLevel >= 2 && th.isAck()
                && !th.isSyn() && !th.isRst() && !th.isFin())
        {
            ushort decodedMss;
            if (verifySynCookie(policy, tuple, th.seqNum() - 1U,
                    th.ackNum() - 1U, nowMs, decodedMss))
            {
                policy.stats.synCookieValid += 1;
                return finalizeVerdict(policy, ClassifyVerdict.high, nowMs);
            }
            // The ACK carried no cookie this policy can accept: count the
            // failed validation. [Ticket 56ec4bfb84] A FIN-bearing ACK is a
            // flag-mix input the socket layer answers with a reset, never a
            // cookie attempt, so it is excluded here too. [Ticket ead1c4c2e8]
            policy.stats.synCookieInvalid += 1;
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

        // Clamp the L4 view to the UDP length and drop a length that
        // exceeds the IPv4 payload. Bytes past the UDP length ride with
        // short frames as Ethernet padding; they carry no token and no
        // QUIC payload. [Ticket 56ec4bfb84]
        immutable size_t ipTotal = ipHdr.totalLength();
        immutable ushort udpLen = uh.length();
        if (ipTotal < ihlBytes || udpLen > ipTotal - ihlBytes)
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        immutable size_t udpStart = ETH_HLEN + ihlBytes + UDP_HLEN;
        immutable size_t udpEnd = ETH_HLEN + ihlBytes + udpLen;
        immutable size_t viewEnd = udpEnd < headView.length ? udpEnd : headView.length;
        const(ubyte)[] udpView = headView[udpStart .. viewEnd];

        FlowTuple tuple = FlowTuple.fromBytes(ipHdr.dstAddr, uh.dstPort(),
                ipHdr.srcAddr, uh.srcPort(), IPPROTO_UDP);
        ClassifyVerdict fTier;
        if (policy.lookupFlow(tuple, nowMs, fTier))
        {
            policy.stats.flowHits += 1;
            return finalizeVerdict(policy, fTier, nowMs);
        }

        if (policy.udpTokenEnabled && udpView.length >= UDP_TOKEN_LEN)
        {
            const(ubyte)[] tok = udpView[0 .. UDP_TOKEN_LEN];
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
                immutable bool tsOk = (tsSec <= nowSec && (nowSec - tsSec) <= policy
                        .replayWindowSec) || (tsSec > nowSec
                        && (tsSec - nowSec) <= policy.maxFutureSkewSec);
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

        if (policy.quicEnabled && (policy.quicPort == 0 || uh.dstPort() == policy.quicPort))
        {
            const(ubyte)[] qRem = udpView; // clamped above: padding stays out
            if (qRem.length == 0)
                return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
            immutable ubyte b0 = qRem[0];
            if ((b0 & 0xC0) == 0x40)
            {
                if (qRem.length >= 1 + QUIC_DCID_LEN)
                {
                    ClassifyVerdict qTier;
                    if (verifyQuicDcidTag(policy, qRem[1 .. 1 + QUIC_DCID_LEN], nowMs, qTier))
                    {
                        policy.stats.quicDcidValid += 1;
                        return finalizeVerdict(policy, qTier, nowMs);
                    }
                }
                policy.stats.quicDcidInvalid += 1;
                return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
            }
            if ((b0 & 0xC0) == 0xC0)
            {
                if ((b0 & 0x30) == 0x00)
                {
                    uint qVer;
                    const(ubyte)[] origDcid;
                    const(ubyte)[] clientScid;
                    const(ubyte)[] rTok;
                    if (!parseQuicInitialPrefix(qRem, qVer, origDcid, clientScid, rTok))
                        return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
                    if (policy.loadLevel >= 2)
                    {
                        if (rTok.length == QUIC_RETRY_TOKEN_LEN
                                && verifyQuicRetryToken(policy, tuple, origDcid, rTok, nowMs))
                        {
                            policy.stats.quicRetryValid += 1;
                            return finalizeVerdict(policy, ClassifyVerdict.high, nowMs);
                        }
                        if (rTok.length > 0)
                            policy.stats.quicRetryInvalid += 1;
                        return finalizeVerdict(policy, ClassifyVerdict.low, nowMs);
                    }
                }
                return finalizeVerdict(policy, ClassifyVerdict.normal, nowMs);
            }
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        }

        if (policy.requireUdpToken)
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        return finalizeVerdict(policy, policy.udpTokenEnabled
                ? ClassifyVerdict.low : ClassifyVerdict.normal, nowMs);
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
    writeU16BE(outBuf[ETH_HLEN + 10 .. ETH_HLEN + 12],
            internetChecksum(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));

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
    import netkraft.net.wire.headers : TCP_HLEN_MIN, writeEthHeader,
        writeIpv4Header, writeTcpHeader;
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
    writeU16BE(outBuf[ETH_HLEN + 10 .. ETH_HLEN + 12],
            internetChecksum(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));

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

/// Zero-copy IPv6 early packet classifier (called from `classifyPacket` on `ETH_P_IPV6`).
private ClassifyVerdict classifyIpv6Packet(size_t MaxFlows)(ref PolicyStateT!MaxFlows policy,
        ref PacketSlice ps, const(ubyte)[] headView, size_t totalLen, ulong nowMs) @safe @nogc nothrow
{
    Ipv6Header ip6;
    if (!parseIpv6Header(ps, ip6) || !ip6.isValid())
        return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);

    immutable size_t payLen = ip6.payloadLength();
    if (totalLen < ETH_HLEN + IPV6_HLEN + payLen)
        return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);

    ubyte nextHdr = ip6.nextHeader;
    size_t l4Offset = ETH_HLEN + IPV6_HLEN;
    size_t payRem = payLen;

    // Walk Hop-by-Hop and Destination Options extension headers (bounded) so
    // prepending an extension header cannot bypass DDoS classification.
    foreach (_step; 0 .. IPV6_MAX_EXT_HEADERS)
    {
        if (nextHdr != IPPROTO_HOPOPTS && nextHdr != IPPROTO_DSTOPTS
                && nextHdr != IPPROTO_ROUTING && nextHdr != IPPROTO_FRAGMENT)
            break;
        if (nextHdr == IPPROTO_FRAGMENT)
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        if (payRem < 8 || ps.remaining() < 8)
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        const(ubyte)[] extHdr;
        if (!ps.peek(8, extHdr))
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        if (nextHdr == IPPROTO_ROUTING && extHdr[3] != 0)
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        immutable size_t hdrLen = (cast(size_t) extHdr[1] + 1) * 8;
        if (hdrLen > payRem || !ps.skip(hdrLen))
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        nextHdr = extHdr[0];
        l4Offset += hdrLen;
        payRem -= hdrLen;
    }

    if (nextHdr == IPPROTO_ICMPV6)
    {
        ubyte icmpType;
        if (ps.peekU8(icmpType) && (icmpType == ICMPV6_NEIGHBOR_SOLICIT
                || icmpType == ICMPV6_NEIGHBOR_ADVERT || icmpType == ICMPV6_ROUTER_SOLICIT
                || icmpType == ICMPV6_ROUTER_ADVERT || icmpType == ICMPV6_REDIRECT || icmpType == ICMPV6_PACKET_TOO_BIG
                || icmpType == ICMPV6_DEST_UNREACH || icmpType == ICMPV6_TIME_EXCEEDED))
            return finalizeVerdict(policy, ClassifyVerdict.control, nowMs);
        return finalizeVerdict(policy, ClassifyVerdict.normal, nowMs);
    }

    if (nextHdr == IPPROTO_TCP)
    {
        TcpHeader th;
        if (!parseTcpHeader(ps, th) || !th.isValid())
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        if (th.isSyn() && th.isFin())
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);

        FlowTuple tuple = FlowTuple.fromV6Bytes(ip6.dstAddr, th.dstPort(),
                ip6.srcAddr, th.srcPort(), IPPROTO_TCP);
        ClassifyVerdict fTier;
        if (policy.lookupFlow(tuple, nowMs, fTier))
        {
            policy.stats.flowHits += 1;
            return finalizeVerdict(policy, fTier, nowMs);
        }
        if (policy.synCookieEnabled && policy.loadLevel >= 2 && th.isAck()
                && !th.isSyn() && !th.isRst() && !th.isFin())
        {
            ushort decodedMss;
            if (verifySynCookie(policy, tuple, th.seqNum() - 1U,
                    th.ackNum() - 1U, nowMs, decodedMss))
            {
                policy.stats.synCookieValid += 1;
                return finalizeVerdict(policy, ClassifyVerdict.high, nowMs);
            }
            // Matches the v4 branch: a FIN-bearing ACK is a flag-mix
            // input, not a cookie attempt. [Ticket ead1c4c2e8]
            policy.stats.synCookieInvalid += 1;
        }
        if (policy.loadLevel >= 2 && th.isSyn() && !th.isAck())
            return finalizeVerdict(policy, ClassifyVerdict.low, nowMs);
        return finalizeVerdict(policy, ClassifyVerdict.normal, nowMs);
    }

    if (nextHdr == IPPROTO_UDP)
    {
        UdpHeader uh;
        if (!parseUdpHeader(ps, uh) || !uh.isValid())
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        // RFC 8200 §8.1: IPv6 UDP checksum of zero is invalid and MUST be discarded.
        if (uh.checksum() == 0)
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);

        immutable ushort udpLen = uh.length();
        if (udpLen > payRem)
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);

        FlowTuple tuple = FlowTuple.fromV6Bytes(ip6.dstAddr, uh.dstPort(),
                ip6.srcAddr, uh.srcPort(), IPPROTO_UDP);
        ClassifyVerdict fTier;
        if (policy.lookupFlow(tuple, nowMs, fTier))
        {
            policy.stats.flowHits += 1;
            return finalizeVerdict(policy, fTier, nowMs);
        }

        immutable size_t udpStart = l4Offset + UDP_HLEN;
        immutable size_t udpEnd = l4Offset + udpLen;
        immutable size_t viewEnd = udpEnd < headView.length ? udpEnd : headView.length;
        const(ubyte)[] udpView = viewEnd >= udpStart ? headView[udpStart .. viewEnd] : null;
        if (policy.udpTokenEnabled && udpView.length >= UDP_TOKEN_LEN)
        {
            const(ubyte)[] tok = udpView[0 .. UDP_TOKEN_LEN];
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
                immutable bool tsOk = (tsSec <= nowSec && (nowSec - tsSec) <= policy
                        .replayWindowSec) || (tsSec > nowSec
                        && (tsSec - nowSec) <= policy.maxFutureSkewSec);
                if (!tsOk)
                {
                    policy.stats.tokenReplay += 1;
                    return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
                }
                ubyte[16] key;
                if (policy.findActiveKey(keyId, nowMs, key))
                {
                    immutable ulong macExp = computeUdpTokenMac(tuple, tok[0],
                            tierRaw, keyId, tsSec, key);
                    if (ctEq64(macGot, macExp))
                    {
                        policy.stats.tokenValid += 1;
                        return finalizeVerdict(policy, cast(ClassifyVerdict) tierRaw, nowMs);
                    }
                }
                policy.stats.tokenInvalid += 1;
                return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
            }
        }

        if (policy.quicEnabled && (policy.quicPort == 0 || uh.dstPort() == policy.quicPort))
        {
            const(ubyte)[] qRem = udpView;
            if (qRem.length == 0)
                return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
            immutable ubyte b0 = qRem[0];
            if ((b0 & 0xC0) == 0x40)
            {
                if (qRem.length >= 1 + QUIC_DCID_LEN)
                {
                    ClassifyVerdict qTier;
                    if (verifyQuicDcidTag(policy, qRem[1 .. 1 + QUIC_DCID_LEN], nowMs, qTier))
                    {
                        policy.stats.quicDcidValid += 1;
                        return finalizeVerdict(policy, qTier, nowMs);
                    }
                }
                policy.stats.quicDcidInvalid += 1;
                return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
            }
            if ((b0 & 0xC0) == 0xC0)
            {
                if ((b0 & 0x30) == 0x00)
                {
                    uint qVer;
                    const(ubyte)[] origDcid;
                    const(ubyte)[] clientScid;
                    const(ubyte)[] rTok;
                    if (!parseQuicInitialPrefix(qRem, qVer, origDcid, clientScid, rTok))
                        return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
                    if (policy.loadLevel >= 2)
                    {
                        if (rTok.length == QUIC_RETRY_TOKEN_LEN
                                && verifyQuicRetryToken(policy, tuple, origDcid, rTok, nowMs))
                        {
                            policy.stats.quicRetryValid += 1;
                            return finalizeVerdict(policy, ClassifyVerdict.high, nowMs);
                        }
                        if (rTok.length > 0)
                            policy.stats.quicRetryInvalid += 1;
                        return finalizeVerdict(policy, ClassifyVerdict.low, nowMs);
                    }
                }
                return finalizeVerdict(policy, ClassifyVerdict.normal, nowMs);
            }
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        }

        if (policy.requireUdpToken)
            return finalizeVerdict(policy, ClassifyVerdict.drop, nowMs);
        return finalizeVerdict(policy, policy.udpTokenEnabled
                ? ClassifyVerdict.low : ClassifyVerdict.normal, nowMs);
    }

    return finalizeVerdict(policy, ClassifyVerdict.normal, nowMs);
}

@("IPv6 early classification: NDP control, zero-csum UDP drop, SYN cookie domain separation")
unittest
{
    PolicyState pol;
    ubyte[16] k = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    pol.installKey(1, k);
    pol.synCookieEnabled = true;
    pol.udpTokenEnabled = true;
    pol.loadLevel = 2;

    ubyte[16] s6 = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    ubyte[16] d6 = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    // IPv6 SYN cookie verifies for exact tuple and is domain-separated from IPv4
    auto tup6 = FlowTuple.fromV6Bytes(d6, 443, s6, 52000, IPPROTO_TCP);
    uint cookie;
    assert(generateSynCookie(pol, tup6, 0x1000, 1440, 1000, cookie));
    ushort decMss;
    assert(verifySynCookie(pol, tup6, 0x1000, cookie, 1000, decMss));
    assert(decMss == 1440);

    // NDP NS -> control verdict
    ubyte[ETH_HLEN + IPV6_HLEN + 8] ndpFrame;
    ndpFrame[12] = 0x86;
    ndpFrame[13] = 0xDD;
    ndpFrame[ETH_HLEN] = 0x60; // version 6
    ndpFrame[ETH_HLEN + 5] = 8; // payloadLen = 8
    ndpFrame[ETH_HLEN + 6] = IPPROTO_ICMPV6;
    ndpFrame[ETH_HLEN + 7] = 255;
    ndpFrame[ETH_HLEN + IPV6_HLEN] = ICMPV6_NEIGHBOR_SOLICIT;
    assert(classifyPacket(pol, ndpFrame[], ndpFrame.length, 1000) == ClassifyVerdict.control);

    // UDPv6 with zero checksum -> drop
    ubyte[ETH_HLEN + IPV6_HLEN + UDP_HLEN] udp0;
    udp0[12] = 0x86;
    udp0[13] = 0xDD;
    udp0[ETH_HLEN] = 0x60;
    udp0[ETH_HLEN + 5] = UDP_HLEN;
    udp0[ETH_HLEN + 6] = IPPROTO_UDP;
    udp0[ETH_HLEN + 7] = 64;
    udp0[ETH_HLEN + IPV6_HLEN + 4] = 0;
    udp0[ETH_HLEN + IPV6_HLEN + 5] = UDP_HLEN; // length = 8, checksum = 0
    assert(classifyPacket(pol, udp0[], udp0.length, 1000) == ClassifyVerdict.drop);
}

@("SipHash-2-4 matches official Aumasson-Bernstein 15-byte test vector")
unittest
{
    static immutable ubyte[16] key = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f
    ];
    static immutable ubyte[15] msg = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e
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
    assert(writeUdpToken(udpPayload[0 .. UDP_TOKEN_LEN], tuple,
            ClassifyVerdict.high, 1, 100, key1));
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

@("Stateless SipHash-2-4 SYN cookies encode MSS, honor one epoch grace, and rotate keys")
unittest
{
    PolicyState p;
    static immutable ubyte[16] k1 = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
        0xdd, 0xee, 0xff, 0x00,
    ];
    static immutable ubyte[16] k2 = [
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67,
        0x89, 0xab, 0xcd, 0xef,
    ];
    p.installKey(1, k1, 0);
    p.synCookieEnabled = true;
    p.setLoadLevel(2);

    immutable ubyte[4] srcIp = [192, 0, 2, 10];
    immutable ubyte[4] dstIp = [10, 0, 2, 15];
    auto tup = FlowTuple.fromBytes(dstIp, 443, srcIp, 52000, IPPROTO_TCP);

    uint cookie;
    assert(generateSynCookie(p, tup, 0x12345678U, 1460, 10_000UL, cookie));
    ushort mssOut;
    assert(verifySynCookie(p, tup, 0x12345678U, cookie, 10_000UL, mssOut));
    assert(mssOut == 1460);

    // One epoch later (+64s) still verifies; two epochs later (+128s) expires.
    assert(verifySynCookie(p, tup, 0x12345678U, cookie, 10_000UL + SYN_COOKIE_EPOCH_MS, mssOut));
    assert(!verifySynCookie(p, tup, 0x12345678U, cookie, 10_000UL + 2 * SYN_COOKIE_EPOCH_MS, mssOut));

    // Wrong 4-tuple or wrong client ISN fails.
    auto wrongTup = FlowTuple.fromBytes(dstIp, 443, srcIp, 52001, IPPROTO_TCP);
    assert(!verifySynCookie(p, wrongTup, 0x12345678U, cookie, 10_000UL, mssOut));
    assert(!verifySynCookie(p, tup, 0x12345679U, cookie, 10_000UL, mssOut));

    // Key rotation preserves old key during grace window.
    p.rotateKey(2, k2, 20_000UL, 30_000UL);
    assert(verifySynCookie(p, tup, 0x12345678U, cookie, 45_000UL, mssOut));
    assert(!verifySynCookie(p, tup, 0x12345678U, cookie, 55_000UL, mssOut));

    // Build 58-byte SYN-ACK frame from pure SYN and verify classifyPacket upgrades ACK.
    ubyte[128] synBuf;
    immutable size_t synLen = buildTestTcpFrame(srcIp, 52000, dstIp, 443, TCP_SYN, synBuf[]);
    ubyte[128] synAckBuf;
    immutable size_t synAckLen = buildStatelessSynCookieFrame(p,
            synBuf[0 .. synLen], 20_000UL, synAckBuf[]);
    assert(synAckLen == SYN_COOKIE_FRAME_LEN);
    assert(p.stats.synCookieSent == 1);

    PacketSlice rps = PacketSlice(synAckBuf[0 .. synAckLen]);
    EthHeader reh;
    Ipv4Header rih;
    TcpHeader rth;
    assert(parseEthHeader(rps, reh));
    assert(parseIpv4Header(rps, rih));
    assert(parseTcpHeader(rps, rth));
    assert(rth.isSyn() && rth.isAck());
    assert(internetChecksum(synAckBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]) == 0);
    assert(transportChecksum(dstIp, srcIp, IPPROTO_TCP,
            synAckBuf[ETH_HLEN + IPV4_HLEN_MIN .. synAckLen]) == 0);

    // Completing client ACK carrying rth.seqNum() + 1 classifies as high.
    ubyte[128] ackBuf;
    immutable size_t ackLen = buildTestTcpFrame(srcIp, 52000, dstIp, 443, TCP_ACK, ackBuf[]);
    // Patch seq = 1 (clientIsn 0 + 1) and ack = rth.seqNum() + 1 matching helper buildTestTcpFrame(seq=0).
    writeU32BE(ackBuf[ETH_HLEN + IPV4_HLEN_MIN + 4 .. ETH_HLEN + IPV4_HLEN_MIN + 8], 1U);
    writeU32BE(ackBuf[ETH_HLEN + IPV4_HLEN_MIN + 8 .. ETH_HLEN + IPV4_HLEN_MIN + 12],
            rth.seqNum() + 1U);
    assert(classifyPacket(p, ackBuf[0 .. ackLen], ackLen, 20_500UL) == ClassifyVerdict.high);
    assert(p.stats.synCookieValid == 1);
}

@("QUIC short-header DCID roaming, forged CID drop, and stateless Retry <= 96 bytes")
unittest
{
    PolicyState p;
    static immutable ubyte[16] qKey = [
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a,
    ];
    p.installKey(7, qKey, 0);
    p.quicEnabled = true;
    p.quicPort = 443;
    p.setLoadLevel(2);

    ubyte[QUIC_DCID_LEN] dcid;
    assert(writeQuicDcidTag(dcid[], ClassifyVerdict.high, 7, 0x4242, qKey));
    ubyte[24] shortPayload;
    shortPayload[0] = 0x43; // QUIC short header (Fixed Bit=1, Form=0)
    shortPayload[1 .. 1 + QUIC_DCID_LEN] = dcid[];
    shortPayload[1 + QUIC_DCID_LEN .. $] = 0x99;

    immutable ubyte[4] dstIp = [10, 0, 2, 15];
    immutable ubyte[4] wifiIp = [192, 0, 2, 11];
    immutable ubyte[4] cellIp = [198, 51, 100, 77];

    ubyte[1280] qBuf;
    // Wi-Fi IP classifies high, and roaming to 5G IP + new sport stays high.
    size_t l1 = buildTestUdpFrame(wifiIp, 51000, dstIp, 443, shortPayload[], qBuf[]);
    assert(classifyPacket(p, qBuf[0 .. l1], l1, 10_000) == ClassifyVerdict.high);
    size_t l2 = buildTestUdpFrame(cellIp, 62001, dstIp, 443, shortPayload[], qBuf[]);
    assert(classifyPacket(p, qBuf[0 .. l2], l2, 10_500) == ClassifyVerdict.high);
    assert(p.stats.quicDcidValid == 2);

    // Forged 1-bit flip in DCID MAC drops immediately.
    shortPayload[15] ^= 0x01;
    size_t lBad = buildTestUdpFrame(cellIp, 62001, dstIp, 443, shortPayload[], qBuf[]);
    assert(classifyPacket(p, qBuf[0 .. lBad], lBad, 10_600) == ClassifyVerdict.drop);
    assert(p.stats.quicDcidInvalid == 1);

    // QUIC Initial without token triggers Retry <= 96 bytes whose token admits Initial #2.
    static immutable ubyte[8] origDcidSeed = [1, 2, 3, 4, 5, 6, 7, 8];
    static immutable ubyte[8] clientScidSeed = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    ];
    ubyte[1200] init1;
    size_t idx = 0;
    init1[idx++] = 0xC3; // Long Header Initial
    writeU32BE(init1[idx .. idx + 4], 1); // QUIC v1
    idx += 4;
    init1[idx++] = 8; // origDCID len
    init1[idx .. idx + 8] = origDcidSeed[];
    idx += 8;
    init1[idx++] = 8; // client SCID len
    init1[idx .. idx + 8] = clientScidSeed[];
    idx += 8;
    init1[idx++] = 0; // token len = 0

    size_t lInit1 = buildTestUdpFrame(wifiIp, 51111, dstIp, 443, init1[], qBuf[]);
    assert(classifyPacket(p, qBuf[0 .. lInit1], lInit1, 20_000) == ClassifyVerdict.drop);

    ubyte[128] retryBuf;
    size_t retryLen = buildStatelessQuicRetryFrame(p, qBuf[0 .. lInit1], 20_000, retryBuf[]);
    assert(retryLen > 0 && retryLen <= 96);
    assert(p.stats.quicRetrySent == 1);

    // Extract server SCID + token from Retry payload and construct client Initial #2.
    immutable size_t qOff = ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN;
    assert((retryBuf[qOff] & 0xF0) == 0xF0);
    immutable ubyte dcidOutLen = retryBuf[qOff + 5];
    assert(dcidOutLen == 8);
    immutable size_t scidOff = qOff + 6 + dcidOutLen;
    immutable ubyte scidOutLen = retryBuf[scidOff];
    assert(scidOutLen == QUIC_RETRY_SCID_LEN);
    const(ubyte)[] serverScid = retryBuf[scidOff + 1 .. scidOff + 1 + scidOutLen];
    const(ubyte)[] rTok = retryBuf[scidOff + 1 + scidOutLen .. scidOff + 1
        + scidOutLen + QUIC_RETRY_TOKEN_LEN];

    ubyte[64] init2;
    size_t j = 0;
    init2[j++] = 0xC3;
    writeU32BE(init2[j .. j + 4], 1);
    j += 4;
    init2[j++] = cast(ubyte) serverScid.length;
    init2[j .. j + serverScid.length] = serverScid[];
    j += serverScid.length;
    init2[j++] = 8;
    init2[j .. j + 8] = clientScidSeed[];
    j += 8;
    init2[j++] = QUIC_RETRY_TOKEN_LEN;
    init2[j .. j + QUIC_RETRY_TOKEN_LEN] = rTok[];
    j += QUIC_RETRY_TOKEN_LEN;

    size_t lInit2 = buildTestUdpFrame(wifiIp, 51111, dstIp, 443, init2[0 .. j], qBuf[]);
    assert(classifyPacket(p, qBuf[0 .. lInit2], lInit2, 20_500) == ClassifyVerdict.high);
    assert(p.stats.quicRetryValid == 1);

    // Verify emitted Retry carries the exact RFC 9001 §5.8 AES-128-GCM tag.
    ubyte[QUIC_RETRY_TAG_LEN] expectedTag;
    computeQuicRetryIntegrityTag(QUIC_VERSION_1, origDcidSeed[],
            retryBuf[qOff .. retryLen - QUIC_RETRY_TAG_LEN], expectedTag);
    assert(retryBuf[retryLen - QUIC_RETRY_TAG_LEN .. retryLen] == expectedTag[]);

    // Forged Retry token fails verification and drops at loadLevel 2.
    init2[j - 1] ^= 0xFF;
    size_t lInitBadTok = buildTestUdpFrame(wifiIp, 51111, dstIp, 443, init2[0 .. j], qBuf[]);
    assert(classifyPacket(p, qBuf[0 .. lInitBadTok], lInitBadTok, 20_500) == ClassifyVerdict.drop);
    assert(p.stats.quicRetryInvalid == 1);
}

@("RFC 9001 Appendix A.4 and RFC 9369 QUIC Retry Integrity Tag vectors")
unittest
{
    static immutable ubyte[8] origDcid = [
        0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08
    ];
    static immutable ubyte[20] v1Body = [
        0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a,
        0x42, 0x62, 0xb5, 0x74, 0x6f, 0x6b, 0x65, 0x6e,
    ];
    static immutable ubyte[16] v1Expected = [
        0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f,
        0x0f, 0x24, 0x96, 0xba,
    ];
    ubyte[16] v1Tag;
    computeQuicRetryIntegrityTag(QUIC_VERSION_1, origDcid[], v1Body[], v1Tag);
    assert(v1Tag == v1Expected);

    static immutable ubyte[20] v2Body = [
        0xc0, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a,
        0x42, 0x62, 0xb5, 0x74, 0x6f, 0x6b, 0x65, 0x6e,
    ];
    static immutable ubyte[16] v2Expected = [
        0x01, 0x9c, 0x9f, 0xa8, 0xe7, 0xee, 0xa7, 0x5a, 0x3d, 0x07, 0xc7, 0x9d,
        0x2d, 0xcc, 0xaf, 0xfa,
    ];
    ubyte[16] v2Tag;
    computeQuicRetryIntegrityTag(QUIC_VERSION_2, origDcid[], v2Body[], v2Tag);
    assert(v2Tag == v2Expected);
}

@("TCP Fast Open cookies bind address and port, expire by epoch, and reject forgeries")
unittest
{
    // Ticket 2fea09befc: the cookie authenticates the peer address, so
    // an off-path spoof cannot obtain early data. RFC 7413 section 5.
    static PolicyState p;
    p = PolicyState.init;
    immutable ubyte[16] k1 = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10
    ];
    p.installKey(7, k1);
    immutable ubyte[4] LOCAL_IP = [10, 0, 0, 5];
    immutable ubyte[4] PEER_IP = [192, 168, 1, 2];
    immutable FlowTuple tup = FlowTuple.fromBytes(LOCAL_IP, 80, PEER_IP, 51000);

    immutable ulong t0 = 10_000UL;
    immutable ulong cookie = generateTfoCookie(p, tup, t0);
    // A full 8-byte cookie verifies for the same tuple.
    assert(verifyTfoCookie(p, tup, cookie, 8, t0));
    // The epoch rides in the top 5 bits and matches the issuing window.
    assert(cast(ubyte)((cookie >> 59) & 0x1F) == tfoCookieEpoch(t0));

    // A spoofed peer address never matches (RFC 7413 5.2).
    immutable ubyte[4] otherPeer = [192, 168, 1, 3];
    immutable FlowTuple wrongPeer = FlowTuple.fromBytes(LOCAL_IP, 80, otherPeer, 51000);
    assert(!verifyTfoCookie(p, wrongPeer, cookie, 8, t0));
    // A different listener port never matches (RFC 7413 5.4.1).
    immutable FlowTuple wrongPort = FlowTuple.fromBytes(LOCAL_IP, 81, PEER_IP, 51000);
    assert(!verifyTfoCookie(p, wrongPort, cookie, 8, t0));

    // The 32-bit-truncated cookie verifies on its high prefix
    // (RFC 7413 4.1.1). A truncated foreign cookie still fails.
    assert(verifyTfoCookie(p, tup, cookie & 0xFFFF_FFFF_0000_0000UL, 4, t0));
    assert(!verifyTfoCookie(p, wrongPeer, cookie & 0xFFFF_FFFF_0000_0000UL, 4, t0));
    // A 6-byte cookie is on the wire grid but not on the 32-bit
    // truncation grid: verification rejects it.
    assert(!verifyTfoCookie(p, tup, cookie, 6, t0));

    // Epoch expiry: the previous epoch stays valid, two rotations
    // expire the cookie (the two-epoch window of verifySynCookie).
    assert(verifyTfoCookie(p, tup, cookie, 8, t0 + TFO_COOKIE_EPOCH_MS));
    assert(!verifyTfoCookie(p, tup, cookie, 8, t0 + 2 * TFO_COOKIE_EPOCH_MS));

    // Key rotation: the old key lives through its grace window and
    // dies after it. The new key issues cookies the verifier accepts.
    immutable ubyte[16] k2 = [
        0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xFA, 0xF9, 0xF8,
        0xF7, 0xF6, 0xF5, 0xF4, 0xF3, 0xF2, 0xF1, 0xF0
    ];
    p.rotateKey(8, k2, 20_000UL, 30_000UL); // grace until 50_000
    assert(verifyTfoCookie(p, tup, cookie, 8, 45_000UL));
    assert(!verifyTfoCookie(p, tup, cookie, 8, 55_000UL));
    immutable ulong fresh = generateTfoCookie(p, tup, 55_000UL);
    assert(verifyTfoCookie(p, tup, fresh, 8, 55_000UL));
}

@("TCP Fast Open cookies are dual-stack and domain-separated")
unittest
{
    // Ticket 2fea09befc with the lesson of 305218a85d: the v6 cookie
    // must hash the real v6 addresses on its own domain tag, never
    // collapse onto the v4 form.
    immutable ubyte[16] v6Peer = [
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05
    ];
    immutable ubyte[16] v6Local = [
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    ];
    immutable FlowTuple tup6 = FlowTuple.fromV6Bytes(v6Local, 80, v6Peer, 51000);
    immutable ulong t0 = 33_000UL;
    immutable ulong c6 = generateTfoCookieDefault(tup6, t0);
    assert(verifyTfoCookieDefault(tup6, c6, 8, t0));
    assert(verifyTfoCookieDefault(tup6, c6 & 0xFFFF_FFFF_0000_0000UL, 4, t0));

    // A different v6 peer fails.
    ubyte[16] other = v6Peer;
    other[15] = 0x06;
    immutable FlowTuple tup6b = FlowTuple.fromV6Bytes(v6Local, 80, other, 51000);
    assert(!verifyTfoCookieDefault(tup6b, c6, 8, t0));

    // The same address pair rendered as v4 must not collide with the
    // v6 cookie: the domain tags differ.
    immutable ubyte[4] mapped = [32, 1, 13, 184];
    immutable FlowTuple tup4 = FlowTuple.fromBytes(mapped, 80, mapped, 51000);
    immutable ulong c4 = generateTfoCookieDefault(tup4, t0);
    assert(verifyTfoCookieDefault(tup4, c4, 8, t0));
    assert(c4 != c6);
    assert(!verifyTfoCookieDefault(tup6, c4, 8, t0));

    // Epoch expiry applies to v6 the same way.
    assert(verifyTfoCookieDefault(tup6, c6, 8, t0 + TFO_COOKIE_EPOCH_MS));
    assert(!verifyTfoCookieDefault(tup6, c6, 8, t0 + 2 * TFO_COOKIE_EPOCH_MS));
}

@("TCP Fast Open cookies fall back to the default secret with no policy key")
unittest
{
    static PolicyState p;
    p = PolicyState.init; // no keys installed
    immutable ubyte[4] LOCAL_IP = [10, 0, 0, 5];
    immutable ubyte[4] CLT_IP = [10, 0, 0, 9];
    immutable FlowTuple tup = FlowTuple.fromBytes(LOCAL_IP, 7, CLT_IP, 40000);
    immutable ulong t0 = 128_000UL;
    immutable ulong cookie = generateTfoCookie(p, tup, t0);
    assert(cookie == generateTfoCookieDefault(tup, t0));
    assert(verifyTfoCookie(p, tup, cookie, 8, t0));
    assert(verifyTfoCookieDefault(tup, cookie, 8, t0));

    // The wire encoding is big-endian and round-trips through the
    // reader, so the option bytes the SYN,ACK carries verify back.
    ubyte[TFO_COOKIE_SIZE] wire;
    tfoCookieToBytes(cookie, wire);
    assert(tfoCookieFromBytes(wire[]) == cookie);
    ubyte[4] trunc = wire[0 .. 4];
    assert(tfoCookieFromBytes(trunc[]) == (cookie & 0xFFFF_FFFF_0000_0000UL));
    assert(verifyTfoCookieDefault(tup, tfoCookieFromBytes(trunc[]), 4, t0));
}
