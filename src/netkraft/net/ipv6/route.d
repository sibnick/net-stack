/// IPv6 128-bit longest-prefix-match (LPM) routing table (`Ticket d206f61bbb`).
module netkraft.net.ipv6.route;

import netkraft.net.wire.addr : IpAddr;

@safe @nogc nothrow pure:

/// Maximum number of entries in the IPv6 routing table.
enum size_t IPV6_MAX_ROUTES = 16;

/// Default Ethernet MTU for IPv6 routes.
enum ushort IPV6_DEFAULT_ROUTE_MTU = 1500;

/// Single IPv6 routing table entry.
struct Ipv6RouteEntry
{
    ubyte[16] prefix;
    ubyte prefixLen;
    ubyte[16] gateway;
    uint metric;
    ushort mtu;
    bool active;
}

/// Result of an IPv6 routing table lookup.
struct Ipv6RouteLookup
{
    bool found;
    bool onLink;
    ubyte[16] nextHop;
    ushort mtu;
    uint metric;
    ubyte prefixLen;
}

/// Returns true when the IPv6 address is `::` (unspecified).
bool isZeroIp6(const ref ubyte[16] ip)
{
    foreach (b; ip)
        if (b != 0)
            return false;
    return true;
}

/// Returns true when the IPv6 address is multicast (`ff00::/8`).
bool isMulticastIp6(const ref ubyte[16] ip)
{
    return ip[0] == 0xFF;
}

/// Returns true when the IPv6 address is link-local (`fe80::/10`).
bool isLinkLocalIp6(const ref ubyte[16] ip)
{
    return ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80;
}

/// Masks `addr` to `prefixLen` bits.
ubyte[16] maskPrefix6(const ref ubyte[16] addr, ubyte prefixLen)
{
    ubyte[16] out_;
    if (prefixLen == 0)
        return out_;
    immutable ubyte clamped = prefixLen > 128 ? 128 : prefixLen;
    immutable size_t fullBytes = clamped / 8;
    immutable ubyte remBits = cast(ubyte)(clamped % 8);
    foreach (i; 0 .. fullBytes)
        out_[i] = addr[i];
    if (remBits != 0)
    {
        immutable ubyte mask = cast(ubyte)(0xFFU << (8 - remBits));
        out_[fullBytes] = cast(ubyte)(addr[fullBytes] & mask);
    }
    return out_;
}

/// Fixed-capacity IPv6 routing table with 128-bit LPM lookup.
struct Ipv6RoutingTable
{
@safe @nogc nothrow pure:
    Ipv6RouteEntry[IPV6_MAX_ROUTES] entries;

    /// Adds or updates a route for `prefix/prefixLen`.
    bool addRoute(const ref ubyte[16] prefix, ubyte prefixLen,
            const ref ubyte[16] gateway, uint metric = 10,
            ushort mtu = IPV6_DEFAULT_ROUTE_MTU)
    {
        if (prefixLen > 128)
            return false;
        immutable ubyte[16] masked = maskPrefix6(prefix, prefixLen);
        immutable ushort effMtu = mtu > 0 ? mtu : IPV6_DEFAULT_ROUTE_MTU;

        foreach (ref e; entries)
        {
            if (e.active && e.prefixLen == prefixLen && e.prefix == masked)
            {
                e.gateway = gateway;
                e.metric = metric;
                e.mtu = effMtu;
                return true;
            }
        }
        foreach (ref e; entries)
        {
            if (!e.active)
            {
                e.prefix = masked;
                e.prefixLen = prefixLen;
                e.gateway = gateway;
                e.metric = metric;
                e.mtu = effMtu;
                e.active = true;
                return true;
            }
        }
        return false;
    }

    /// Removes the matching route entry. Returns true if a route was removed.
    bool removeRoute(const ref ubyte[16] prefix, ubyte prefixLen)
    {
        if (prefixLen > 128)
            return false;
        immutable ubyte[16] masked = maskPrefix6(prefix, prefixLen);
        foreach (ref e; entries)
        {
            if (e.active && e.prefixLen == prefixLen && e.prefix == masked)
            {
                e.active = false;
                return true;
            }
        }
        return false;
    }

    /// Performs 128-bit longest-prefix-match lookup (tie-break by lowest metric).
    Ipv6RouteLookup lookup(const ref ubyte[16] dstIp) const
    {
        Ipv6RouteLookup best;
        // Link-local destinations are always on-link.
        if (isLinkLocalIp6(dstIp))
        {
            best.found = true;
            best.onLink = true;
            best.nextHop = dstIp;
            best.mtu = IPV6_DEFAULT_ROUTE_MTU;
            best.prefixLen = 10;
            return best;
        }

        immutable IpAddr dst = IpAddr.v6(dstIp);
        foreach (ref e; entries)
        {
            if (!e.active)
                continue;
            immutable IpAddr pfx = IpAddr.v6(e.prefix);
            if (!dst.prefixMatches(pfx, e.prefixLen))
                continue;

            if (!best.found
                    || e.prefixLen > best.prefixLen
                    || (e.prefixLen == best.prefixLen && e.metric < best.metric))
            {
                best.found = true;
                best.onLink = isZeroIp6(e.gateway);
                best.nextHop = best.onLink ? dstIp : e.gateway;
                best.mtu = e.mtu;
                best.metric = e.metric;
                best.prefixLen = e.prefixLen;
            }
        }
        return best;
    }
}

unittest
{
    Ipv6RoutingTable rt;
    ubyte[16] zero;
    ubyte[16] gw = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    ubyte[16] lan = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert(rt.addRoute(zero, 0, gw, 100, 1500));
    assert(rt.addRoute(lan, 64, zero, 10, 1500));

    ubyte[16] localPeer = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
    auto r1 = rt.lookup(localPeer);
    assert(r1.found && r1.onLink && r1.nextHop == localPeer && r1.prefixLen == 64);

    ubyte[16] remotePeer = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    auto r2 = rt.lookup(remotePeer);
    assert(r2.found && !r2.onLink && r2.nextHop == gw && r2.prefixLen == 0);
}
