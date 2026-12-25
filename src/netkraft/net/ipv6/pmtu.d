/// IPv6 Path MTU Discovery cache with RFC 8201 1280-byte floor (`Ticket d206f61bbb`).
module netkraft.net.ipv6.pmtu;

import netkraft.net.wire.ipv6 : IPV6_MIN_MTU;

@safe @nogc nothrow pure:

enum size_t IPV6_PMTU_CACHE_SIZE = 32;
enum ushort IPV6_DEFAULT_ETHER_MTU = 1500;
enum ulong IPV6_PMTU_DEFAULT_AGING_MS = 600_000; // 10 minutes per RFC 8201 §4

struct Ipv6PmtuEntry
{
    ubyte[16] dstIp;
    ushort mtu;
    ulong updatedMs;
    bool active;
}

/// Fixed-size IPv6 Path MTU Discovery cache.
struct Ipv6PmtuCache
{
@safe @nogc nothrow pure:
    Ipv6PmtuEntry[IPV6_PMTU_CACHE_SIZE] entries;
    ushort defaultMtu = IPV6_DEFAULT_ETHER_MTU;
    ulong agingMs = IPV6_PMTU_DEFAULT_AGING_MS;

    /// Returns the effective Path MTU for `dstIp`, clamped to [IPV6_MIN_MTU, routeMtu].
    ushort getMtu(const ref ubyte[16] dstIp, ushort routeMtu, ulong nowMs)
    {
        ushort baseMtu = routeMtu >= IPV6_MIN_MTU ? routeMtu : defaultMtu;
        if (baseMtu < IPV6_MIN_MTU)
            baseMtu = IPV6_MIN_MTU;

        foreach (ref e; entries)
        {
            if (!e.active || e.dstIp != dstIp)
                continue;
            if (nowMs >= e.updatedMs && (nowMs - e.updatedMs) >= agingMs)
            {
                e.active = false;
                return baseMtu;
            }
            ushort m = e.mtu < baseMtu ? e.mtu : baseMtu;
            return m < IPV6_MIN_MTU ? IPV6_MIN_MTU : m;
        }
        return baseMtu;
    }

    /// Updates cached PMTU from an ICMPv6 Packet Too Big message (RFC 8201).
    /// Never stores an MTU below 1280 bytes and never raises the cached MTU.
    ushort updateFromPacketTooBig(const ref ubyte[16] dstIp, uint reportedMtu, ulong nowMs)
    {
        ushort current = getMtu(dstIp, defaultMtu, nowMs);
        uint clamped = reportedMtu;
        if (clamped < IPV6_MIN_MTU)
            clamped = IPV6_MIN_MTU;
        if (clamped > defaultMtu)
            clamped = defaultMtu;
        ushort candidate = cast(ushort) clamped;
        if (candidate > current)
            candidate = current;

        size_t idx = findOrAllocSlot(dstIp);
        entries[idx].dstIp = dstIp;
        entries[idx].mtu = candidate;
        entries[idx].updatedMs = nowMs;
        entries[idx].active = true;
        return candidate;
    }

    private size_t findOrAllocSlot(const ref ubyte[16] dstIp) const
    {
        size_t emptyIdx = entries.length;
        size_t oldestIdx = 0;
        ulong oldestTs = ulong.max;
        foreach (i, ref e; entries)
        {
            if (e.active && e.dstIp == dstIp)
                return i;
            if (!e.active)
            {
                if (emptyIdx == entries.length)
                    emptyIdx = i;
                continue;
            }
            if (e.updatedMs < oldestTs)
            {
                oldestTs = e.updatedMs;
                oldestIdx = i;
            }
        }
        return emptyIdx < entries.length ? emptyIdx : oldestIdx;
    }
}

unittest
{
    Ipv6PmtuCache cache;
    ubyte[16] dst = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    assert(cache.getMtu(dst, 1500, 100) == 1500);

    // PTB lowers MTU to 1400
    assert(cache.updateFromPacketTooBig(dst, 1400, 200) == 1400);
    assert(cache.getMtu(dst, 1500, 300) == 1400);

    // PTB below 1280 clamps to 1280 (RFC 8201)
    assert(cache.updateFromPacketTooBig(dst, 576, 400) == IPV6_MIN_MTU);
    assert(cache.getMtu(dst, 1500, 500) == IPV6_MIN_MTU);

    // Ages out after 10 minutes
    assert(cache.getMtu(dst, 1500, 400 + IPV6_PMTU_DEFAULT_AGING_MS) == 1500);
}
