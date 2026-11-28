/// Path MTU Discovery cache and RFC 1191 plateau fallback.
module netkraft.net.ipv4.pmtu;

@safe @nogc nothrow pure:

/// Maximum number of entries in the Path MTU cache.
enum size_t PMTU_CACHE_SIZE = 32;

/// Minimum IPv4 Path MTU required by RFC 791 and RFC 1191.
enum ushort IPV4_MIN_MTU = 68;

/// Default Ethernet interface MTU.
enum ushort DEFAULT_ETHER_MTU = 1500;

/// Default Path MTU aging timeout in milliseconds (10 minutes per RFC 1191).
enum ulong PMTU_DEFAULT_AGING_MS = 600_000;

/// Standard RFC 1191 MTU plateau values in descending order.
immutable ushort[7] PMTU_PLATEAUS = [1500, 1492, 1006, 576, 508, 296, 68];

/// Single destination Path MTU entry.
struct PmtuEntry
{
    ubyte[4] dstIp;
    ushort mtu;
    ulong updatedMs;
    bool active;
}

/// Fixed-size Path MTU Discovery cache.
struct PmtuCache
{
@safe @nogc nothrow pure:
    PmtuEntry[PMTU_CACHE_SIZE] entries;
    ushort defaultMtu = DEFAULT_ETHER_MTU;
    ulong agingMs = PMTU_DEFAULT_AGING_MS;

    /// Returns the effective Path MTU for dstIp, bounded by routeMtu.
    ushort getMtu(const ref ubyte[4] dstIp, ushort routeMtu, ulong nowMs)
    {
        ushort baseMtu = routeMtu > 0 ? routeMtu : defaultMtu;
        foreach (ref entry; entries)
        {
            if (!entry.active || entry.dstIp != dstIp)
                continue;
            if (nowMs >= entry.updatedMs && (nowMs - entry.updatedMs) >= agingMs)
            {
                entry.active = false;
                return baseMtu;
            }
            return entry.mtu < baseMtu ? entry.mtu : baseMtu;
        }
        return baseMtu;
    }

    /// Updates the Path MTU for dstIp from an ICMP Fragmentation Needed message.
    /// Returns the new effective MTU stored in the cache.
    ushort updateFromFragNeeded(const ref ubyte[4] dstIp, ushort nextHopMtu, ulong nowMs)
    {
        ushort currentMtu = getMtu(dstIp, defaultMtu, nowMs);
        ushort candidate = nextHopMtu;

        if (candidate == 0)
        {
            candidate = stepDownPlateau(currentMtu);
        }

        if (candidate < IPV4_MIN_MTU)
            candidate = IPV4_MIN_MTU;
        if (candidate > defaultMtu)
            candidate = defaultMtu;

        // Only lower the cached PMTU on Fragmentation Needed.
        if (candidate > currentMtu)
            candidate = currentMtu;

        size_t idx = findOrAllocSlot(dstIp);
        entries[idx].dstIp = dstIp;
        entries[idx].mtu = candidate;
        entries[idx].updatedMs = nowMs;
        entries[idx].active = true;
        return candidate;
    }

    /// Expires aged Path MTU entries so higher MTUs can be probed again.
    void expire(ulong nowMs)
    {
        foreach (ref entry; entries)
        {
            if (!entry.active)
                continue;
            if (nowMs >= entry.updatedMs && (nowMs - entry.updatedMs) >= agingMs)
                entry.active = false;
        }
    }

    private ushort stepDownPlateau(ushort currentMtu) const
    {
        foreach (plateau; PMTU_PLATEAUS)
        {
            if (plateau < currentMtu)
                return plateau;
        }
        return IPV4_MIN_MTU;
    }

    private size_t findOrAllocSlot(const ref ubyte[4] dstIp)
    {
        size_t emptyIdx = PMTU_CACHE_SIZE;
        size_t oldestIdx = 0;

        foreach (i, ref entry; entries)
        {
            if (entry.active && entry.dstIp == dstIp)
                return i;
            if (!entry.active && emptyIdx == PMTU_CACHE_SIZE)
                emptyIdx = i;
            if (entry.updatedMs < entries[oldestIdx].updatedMs)
                oldestIdx = i;
        }

        return emptyIdx < PMTU_CACHE_SIZE ? emptyIdx : oldestIdx;
    }
}

unittest
{
    PmtuCache cache;
    static immutable ubyte[4] dst = [93, 184, 216, 34];

    assert(cache.getMtu(dst, 1500, 100) == 1500);

    // Explicit Next-Hop MTU in ICMP Frag Needed.
    assert(cache.updateFromFragNeeded(dst, 1280, 200) == 1280);
    assert(cache.getMtu(dst, 1500, 300) == 1280);
    assert(cache.getMtu(dst, 1200, 300) == 1200);

    // Zero Next-Hop MTU steps down to next RFC 1191 plateau (< 1280 -> 1006).
    assert(cache.updateFromFragNeeded(dst, 0, 400) == 1006);
    assert(cache.getMtu(dst, 1500, 500) == 1006);

    // Higher Next-Hop MTU does not raise cached PMTU before aging.
    assert(cache.updateFromFragNeeded(dst, 1400, 600) == 1006);

    // Clamp below IPV4_MIN_MTU.
    assert(cache.updateFromFragNeeded(dst, 40, 700) == IPV4_MIN_MTU);

    // Aging resets PMTU back to route/default MTU.
    assert(cache.getMtu(dst, 1500, 700 + PMTU_DEFAULT_AGING_MS) == 1500);
}
