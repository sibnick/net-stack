/// ARP cache and resolution for IPv4 over Ethernet.
module netkraft.net.ipv4.arp;

import netkraft.net.wire.headers : ARP_HLEN, ARP_HTYPE_ETHER, ARP_OP_REPLY, ARP_OP_REQUEST,
    ArpHeader, ETH_HLEN, ETH_P_ARP, ETH_P_IP, EthHeader, parseArpHeader,
    writeArpHeader, writeEthHeader;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;

@safe @nogc nothrow:

/// Maximum number of entries in the fixed-size ARP cache.
enum size_t ARP_CACHE_SIZE = 32;

/// Default ARP entry time-to-live in milliseconds (5 minutes).
enum ulong ARP_DEFAULT_TTL_MS = 300_000;

/// Default interval between ARP request retries in milliseconds.
enum ulong ARP_DEFAULT_RETRY_MS = 1_000;

/// Default maximum number of ARP request retries.
enum uint ARP_DEFAULT_MAX_RETRIES = 3;

/// Ethernet broadcast MAC address.
immutable ubyte[6] ETH_BROADCAST_MAC = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];

/// State of an ARP cache entry.
enum ArpState : ubyte
{
    empty = 0,
    incomplete = 1,
    reachable = 2,
    stale = 3,
}

/// Result of processing an incoming ARP packet.
enum ArpPacketResult : ubyte
{
    ignored = 0,
    updated = 1,
    replyGenerated = 2,
    invalid = 3,
}

/// Single entry in the ARP cache table.
struct ArpEntry
{
    ubyte[4] ipAddr;
    ubyte[6] macAddr;
    ulong updatedMs;
    uint retries;
    ArpState state;
}

/// Fixed-size ARP cache with timeout and retry tracking.
struct ArpCache
{
@safe @nogc nothrow pure:
    ArpEntry[ARP_CACHE_SIZE] entries;
    ulong entryTtlMs = ARP_DEFAULT_TTL_MS;
    ulong retryIntervalMs = ARP_DEFAULT_RETRY_MS;
    uint maxRetries = ARP_DEFAULT_MAX_RETRIES;

    /// Looks up a reachable MAC address for the given IPv4 address.
    /// Marks expired entries as stale and returns false.
    bool lookup(const ref ubyte[4] ip, ulong nowMs, out ubyte[6] mac)
    {
        foreach (ref entry; entries)
        {
            if (entry.state == ArpState.empty)
                continue;
            if (entry.ipAddr != ip)
                continue;
            if (entry.state == ArpState.reachable)
            {
                if (nowMs >= entry.updatedMs && (nowMs - entry.updatedMs) >= entryTtlMs)
                {
                    entry.state = ArpState.stale;
                    return false;
                }
                mac = entry.macAddr;
                return true;
            }
            return false;
        }
        return false;
    }

    /// Inserts or updates a reachable IP-to-MAC mapping.
    void update(const ref ubyte[4] ip, const ref ubyte[6] mac, ulong nowMs)
    {
        if (isZeroIp(ip))
            return;

        size_t idx = findOrAllocSlot(ip);
        entries[idx].ipAddr = ip;
        entries[idx].macAddr = mac;
        entries[idx].updatedMs = nowMs;
        entries[idx].retries = 0;
        entries[idx].state = ArpState.reachable;
    }

    /// Records that an ARP request was sent for an unresolved IPv4 address.
    void markIncomplete(const ref ubyte[4] ip, ulong nowMs)
    {
        if (isZeroIp(ip))
            return;

        foreach (ref entry; entries)
        {
            if (entry.state != ArpState.empty && entry.ipAddr == ip)
            {
                if (entry.state == ArpState.incomplete)
                {
                    entry.retries += 1;
                }
                else
                {
                    entry.state = ArpState.incomplete;
                    entry.retries = 1;
                }
                entry.updatedMs = nowMs;
                return;
            }
        }

        size_t idx = findOrAllocSlot(ip);
        entries[idx].ipAddr = ip;
        entries[idx].macAddr = [0, 0, 0, 0, 0, 0];
        entries[idx].updatedMs = nowMs;
        entries[idx].retries = 1;
        entries[idx].state = ArpState.incomplete;
    }

    /// Returns true if the caller should send an ARP request for this IPv4 address.
    bool shouldSendRequest(const ref ubyte[4] ip, ulong nowMs) const
    {
        if (isZeroIp(ip))
            return false;

        foreach (ref entry; entries)
        {
            if (entry.state == ArpState.empty)
                continue;
            if (entry.ipAddr != ip)
                continue;
            if (entry.state == ArpState.reachable)
                return false;
            if (entry.state == ArpState.stale)
                return true;
            if (entry.state == ArpState.incomplete)
            {
                if (entry.retries >= maxRetries)
                    return false;
                return nowMs >= entry.updatedMs && (nowMs - entry.updatedMs) >= retryIntervalMs;
            }
        }
        return true;
    }

    /// Expires stale reachable entries and failed incomplete entries.
    void expire(ulong nowMs)
    {
        foreach (ref entry; entries)
        {
            if (entry.state == ArpState.reachable)
            {
                if (nowMs >= entry.updatedMs && (nowMs - entry.updatedMs) >= entryTtlMs)
                    entry.state = ArpState.stale;
            }
            else if (entry.state == ArpState.incomplete)
            {
                if (entry.retries >= maxRetries
                    && nowMs >= entry.updatedMs
                    && (nowMs - entry.updatedMs) >= retryIntervalMs)
                {
                    entry.state = ArpState.empty;
                }
            }
        }
    }

    /// Returns true if an entry exists for the given IPv4 address.
    bool hasEntry(const ref ubyte[4] ip) const
    {
        foreach (ref entry; entries)
        {
            if (entry.state != ArpState.empty && entry.ipAddr == ip)
                return true;
        }
        return false;
    }

    private size_t findOrAllocSlot(const ref ubyte[4] ip)
    {
        size_t emptyIdx = ARP_CACHE_SIZE;
        size_t staleIdx = ARP_CACHE_SIZE;
        size_t oldestIdx = 0;

        foreach (i, ref entry; entries)
        {
            if (entry.state != ArpState.empty && entry.ipAddr == ip)
                return i;
            if (entry.state == ArpState.empty && emptyIdx == ARP_CACHE_SIZE)
                emptyIdx = i;
            if (entry.state == ArpState.stale && staleIdx == ARP_CACHE_SIZE)
                staleIdx = i;
            if (entry.updatedMs < entries[oldestIdx].updatedMs)
                oldestIdx = i;
        }

        if (emptyIdx < ARP_CACHE_SIZE)
            return emptyIdx;
        if (staleIdx < ARP_CACHE_SIZE)
            return staleIdx;
        return oldestIdx;
    }
}

/// Processes an incoming ARP payload and writes an ARP reply frame if needed.
ArpPacketResult processArpPacket(
    ref ArpCache cache,
    const(ubyte)[] arpPayload,
    const ref ubyte[4] localIp,
    const ref ubyte[6] localMac,
    ulong nowMs,
    ubyte[] txBuf,
    out size_t txLen) pure
{
    txLen = 0;
    auto slice = PacketSlice(arpPayload);
    ArpHeader hdr;
    if (!parseArpHeader(slice, hdr))
        return ArpPacketResult.invalid;

    if (hdr.htype() != ARP_HTYPE_ETHER || hdr.ptype() != ETH_P_IP)
        return ArpPacketResult.invalid;
    if (hdr.hlen != 6 || hdr.plen != 4)
        return ArpPacketResult.invalid;

    bool targetIsLocal = (hdr.tpa == localIp);
    bool mergeFlag = false;
    if (cache.hasEntry(hdr.spa) || targetIsLocal)
    {
        cache.update(hdr.spa, hdr.sha, nowMs);
        mergeFlag = true;
    }

    ushort oper = hdr.oper();
    if (oper == ARP_OP_REQUEST && targetIsLocal)
    {
        if (!buildArpFrame(
                ARP_OP_REPLY,
                localIp,
                localMac,
                hdr.spa,
                hdr.sha,
                hdr.sha,
                txBuf,
                txLen))
        {
            return ArpPacketResult.invalid;
        }
        return ArpPacketResult.replyGenerated;
    }

    if (oper == ARP_OP_REPLY && targetIsLocal)
        return ArpPacketResult.updated;

    return mergeFlag ? ArpPacketResult.updated : ArpPacketResult.ignored;
}

/// Builds an Ethernet broadcast ARP request frame into txBuf.
bool buildArpRequest(
    const ref ubyte[4] srcIp,
    const ref ubyte[6] srcMac,
    const ref ubyte[4] targetIp,
    ubyte[] txBuf,
    out size_t txLen) pure
{
    static immutable ubyte[6] zeroMac = [0, 0, 0, 0, 0, 0];
    return buildArpFrame(
        ARP_OP_REQUEST,
        srcIp,
        srcMac,
        targetIp,
        zeroMac,
        ETH_BROADCAST_MAC,
        txBuf,
        txLen);
}

private bool buildArpFrame(
    ushort oper,
    const ref ubyte[4] shaIp,
    const ref ubyte[6] shaMac,
    const ref ubyte[4] thaIp,
    const ref ubyte[6] thaMac,
    const ref ubyte[6] ethDstMac,
    ubyte[] txBuf,
    out size_t txLen) pure
{
    txLen = 0;
    if (txBuf.length < ETH_HLEN + ARP_HLEN)
        return false;

    EthHeader eth;
    eth.dstMac = ethDstMac;
    eth.srcMac = shaMac;
    eth.etherType(ETH_P_ARP);

    ArpHeader arp;
    arp.htype(ARP_HTYPE_ETHER);
    arp.ptype(ETH_P_IP);
    arp.hlen = 6;
    arp.plen = 4;
    arp.oper(oper);
    arp.sha = shaMac;
    arp.spa = shaIp;
    arp.tha = thaMac;
    arp.tpa = thaIp;

    auto outSlice = MutPacketSlice(txBuf);
    if (!writeEthHeader(outSlice, eth))
        return false;
    if (!writeArpHeader(outSlice, arp))
        return false;

    txLen = ETH_HLEN + ARP_HLEN;
    return true;
}

private bool isZeroIp(const ref ubyte[4] ip) pure
{
    return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0;
}

unittest
{
    ArpCache cache;
    static immutable ubyte[4] localIp = [10, 0, 2, 15];
    static immutable ubyte[6] localMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    static immutable ubyte[4] peerIp = [10, 0, 2, 2];
    static immutable ubyte[6] peerMac = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];

    ubyte[6] resolved;
    assert(!cache.lookup(peerIp, 100, resolved));
    assert(cache.shouldSendRequest(peerIp, 100));

    // Build an ARP request and verify frame fields.
    ubyte[64] txBuf;
    size_t txLen;
    assert(buildArpRequest(localIp, localMac, peerIp, txBuf[], txLen));
    assert(txLen == ETH_HLEN + ARP_HLEN);
    assert(txBuf[0 .. 6] == ETH_BROADCAST_MAC);
    cache.markIncomplete(peerIp, 100);
    assert(!cache.shouldSendRequest(peerIp, 500));
    assert(cache.shouldSendRequest(peerIp, 1100));

    // Process an incoming ARP request for localIp.
    ubyte[64] reqBuf;
    size_t reqLen;
    assert(buildArpRequest(peerIp, peerMac, localIp, reqBuf[], reqLen));
    auto res = processArpPacket(
        cache,
        reqBuf[ETH_HLEN .. reqLen],
        localIp,
        localMac,
        1200,
        txBuf[],
        txLen);
    assert(res == ArpPacketResult.replyGenerated);
    assert(txLen == ETH_HLEN + ARP_HLEN);
    assert(cache.lookup(peerIp, 1300, resolved));
    assert(resolved == peerMac);

    // Verify TTL expiration marks entry stale.
    assert(!cache.lookup(peerIp, 1200 + ARP_DEFAULT_TTL_MS, resolved));
    assert(cache.shouldSendRequest(peerIp, 1200 + ARP_DEFAULT_TTL_MS));
}
