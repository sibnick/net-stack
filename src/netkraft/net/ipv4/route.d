/// IPv4 routing table and longest-prefix match lookup.
module netkraft.net.ipv4.route;

import netkraft.net.wire.endian : readU32BE, writeU32BE;

@safe @nogc nothrow pure:

/// Maximum number of entries in the static routing table.
enum size_t MAX_ROUTES = 16;

/// Default Ethernet MTU used when a route does not specify an MTU.
enum ushort DEFAULT_ROUTE_MTU = 1500;

/// Single IPv4 routing table entry.
struct RouteEntry
{
    ubyte[4] prefix;
    ubyte[4] netmask;
    ubyte[4] gateway;
    ubyte prefixLen;
    uint metric;
    ushort mtu;
    bool active;
}

/// Result of an IPv4 routing table lookup.
struct RouteLookupResult
{
    bool found;
    bool onLink;
    ubyte[4] nextHop;
    ushort mtu;
    uint metric;
    ubyte prefixLen;
}

/// Converts a 4-byte IPv4 address to a host-order 32-bit integer.
uint ipToU32(const ref ubyte[4] ip)
{
    return readU32BE(ip);
}

/// Converts a host-order 32-bit integer to a 4-byte IPv4 address.
ubyte[4] u32ToIp(uint v)
{
    ubyte[4] ip;
    writeU32BE(ip, v);
    return ip;
}

/// Returns true when the IPv4 address is 0.0.0.0.
bool isZeroIp(const ref ubyte[4] ip)
{
    return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0;
}

/// Returns true when the IPv4 address is 255.255.255.255.
bool isBroadcastIp(const ref ubyte[4] ip)
{
    return ip[0] == 0xFF && ip[1] == 0xFF && ip[2] == 0xFF && ip[3] == 0xFF;
}

/// Returns true when the IPv4 address is in the multicast range 224.0.0.0/4.
bool isMulticastIp(const ref ubyte[4] ip)
{
    return (ip[0] & 0xF0) == 0xE0;
}

/// Returns true when the netmask is a valid contiguous CIDR mask.
bool isContiguousNetmask(const ref ubyte[4] netmask)
{
    uint mask = ipToU32(netmask);
    if (mask == 0)
        return true;
    uint inv = ~mask;
    return (inv & (inv + 1)) == 0;
}

/// Computes the CIDR prefix length (0..32) from a contiguous netmask.
ubyte netmaskToPrefixLen(const ref ubyte[4] netmask)
{
    uint mask = ipToU32(netmask);
    ubyte bits = 0;
    while ((mask & 0x80000000U) != 0)
    {
        bits += 1;
        mask <<= 1;
    }
    return bits;
}

/// Fixed-size IPv4 routing table with longest-prefix match lookup.
struct RoutingTable
{
@safe @nogc nothrow pure:
    RouteEntry[MAX_ROUTES] entries;

    /// Adds or updates a route entry. Returns false if the mask is invalid or the table is full.
    bool addRoute(
        const ref ubyte[4] prefix,
        const ref ubyte[4] netmask,
        const ref ubyte[4] gateway,
        uint metric = 0,
        ushort mtu = DEFAULT_ROUTE_MTU)
    {
        if (!isContiguousNetmask(netmask))
            return false;

        uint pfxU32 = ipToU32(prefix) & ipToU32(netmask);
        ubyte[4] maskedPrefix = u32ToIp(pfxU32);
        ubyte pLen = netmaskToPrefixLen(netmask);
        ushort effectiveMtu = mtu == 0 ? DEFAULT_ROUTE_MTU : mtu;

        size_t emptyIdx = MAX_ROUTES;
        foreach (i, ref entry; entries)
        {
            if (entry.active)
            {
                if (entry.prefix == maskedPrefix && entry.netmask == netmask)
                {
                    entry.gateway = gateway;
                    entry.metric = metric;
                    entry.mtu = effectiveMtu;
                    entry.prefixLen = pLen;
                    return true;
                }
            }
            else if (emptyIdx == MAX_ROUTES)
            {
                emptyIdx = i;
            }
        }

        if (emptyIdx == MAX_ROUTES)
            return false;

        entries[emptyIdx].prefix = maskedPrefix;
        entries[emptyIdx].netmask = netmask;
        entries[emptyIdx].gateway = gateway;
        entries[emptyIdx].prefixLen = pLen;
        entries[emptyIdx].metric = metric;
        entries[emptyIdx].mtu = effectiveMtu;
        entries[emptyIdx].active = true;
        return true;
    }

    /// Removes the matching route entry. Returns true if a route was removed.
    bool removeRoute(const ref ubyte[4] prefix, const ref ubyte[4] netmask)
    {
        uint pfxU32 = ipToU32(prefix) & ipToU32(netmask);
        ubyte[4] maskedPrefix = u32ToIp(pfxU32);

        foreach (ref entry; entries)
        {
            if (entry.active && entry.prefix == maskedPrefix && entry.netmask == netmask)
            {
                entry.active = false;
                return true;
            }
        }
        return false;
    }

    /// Looks up the best route for dstIp using longest-prefix match and lowest metric.
    RouteLookupResult lookup(const ref ubyte[4] dstIp) const
    {
        RouteLookupResult res;
        uint dstU32 = ipToU32(dstIp);
        size_t bestIdx = MAX_ROUTES;

        foreach (i, ref entry; entries)
        {
            if (!entry.active)
                continue;

            uint maskU32 = ipToU32(entry.netmask);
            uint pfxU32 = ipToU32(entry.prefix);
            if ((dstU32 & maskU32) != pfxU32)
                continue;

            if (bestIdx == MAX_ROUTES)
            {
                bestIdx = i;
            }
            else if (entry.prefixLen > entries[bestIdx].prefixLen)
            {
                bestIdx = i;
            }
            else if (entry.prefixLen == entries[bestIdx].prefixLen
                && entry.metric < entries[bestIdx].metric)
            {
                bestIdx = i;
            }
        }

        if (bestIdx == MAX_ROUTES)
            return res;

        const best = entries[bestIdx];
        res.found = true;
        res.onLink = isZeroIp(best.gateway);
        res.nextHop = res.onLink ? dstIp : best.gateway;
        res.mtu = best.mtu;
        res.metric = best.metric;
        res.prefixLen = best.prefixLen;
        return res;
    }
}

unittest
{
    RoutingTable rt;
    static immutable ubyte[4] zeroIp = [0, 0, 0, 0];
    static immutable ubyte[4] defaultMask = [0, 0, 0, 0];
    static immutable ubyte[4] gwDefault = [10, 0, 2, 2];

    static immutable ubyte[4] lanPrefix = [10, 0, 2, 0];
    static immutable ubyte[4] lanMask = [255, 255, 255, 0];

    static immutable ubyte[4] hostPrefix = [10, 0, 2, 99];
    static immutable ubyte[4] hostMask = [255, 255, 255, 255];
    static immutable ubyte[4] gwHost = [10, 0, 2, 254];

    assert(rt.addRoute(zeroIp, defaultMask, gwDefault, 100, 1500));
    assert(rt.addRoute(lanPrefix, lanMask, zeroIp, 10, 1500));
    assert(rt.addRoute(hostPrefix, hostMask, gwHost, 5, 1400));

    // Reject non-contiguous netmask.
    static immutable ubyte[4] badMask = [255, 0, 255, 0];
    assert(!rt.addRoute(lanPrefix, badMask, zeroIp));

    // External IP uses default gateway.
    static immutable ubyte[4] extIp = [1, 1, 1, 1];
    auto r1 = rt.lookup(extIp);
    assert(r1.found && !r1.onLink && r1.nextHop == gwDefault && r1.prefixLen == 0);

    // Local subnet IP is on-link.
    static immutable ubyte[4] lanIp = [10, 0, 2, 42];
    auto r2 = rt.lookup(lanIp);
    assert(r2.found && r2.onLink && r2.nextHop == lanIp && r2.prefixLen == 24);

    // Host route wins over /24 subnet route.
    auto r3 = rt.lookup(hostPrefix);
    assert(r3.found && !r3.onLink && r3.nextHop == gwHost && r3.mtu == 1400 && r3.prefixLen == 32);

    // Removing host route falls back to /24 subnet route.
    assert(rt.removeRoute(hostPrefix, hostMask));
    auto r4 = rt.lookup(hostPrefix);
    assert(r4.found && r4.onLink && r4.nextHop == hostPrefix && r4.prefixLen == 24);
}
