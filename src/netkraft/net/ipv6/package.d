/// Layer 2/3 IPv6 stack: interface addresses/DAD, Lem-synthesized NDP, ICMPv6,
/// 128-bit LPM routing, RFC 8201 PMTU discovery, and frame dispatch (`Ticket d206f61bbb`).
module netkraft.net.ipv6;

@safe @nogc nothrow:

public import netkraft.net.ipv6.addr;
public import netkraft.net.ipv6.ndp;
public import netkraft.net.ipv6.icmpv6;
public import netkraft.net.ipv6.route;
public import netkraft.net.ipv6.pmtu;
public import netkraft.net.ipv6.dispatch;

unittest
{
    assert(IPV6_MAX_ADDRS == 8);
    assert(NDP_CACHE_SIZE == 64);
}
