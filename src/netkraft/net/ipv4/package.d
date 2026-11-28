/// IPv4, ICMP, and ARP protocol engines.
module netkraft.net.ipv4;

@safe @nogc nothrow:

public import netkraft.net.ipv4.arp;
public import netkraft.net.ipv4.route;
public import netkraft.net.ipv4.pmtu;
public import netkraft.net.ipv4.icmp;
public import netkraft.net.ipv4.dispatch;

unittest
{
    assert(uint.sizeof == 4);
    assert(ARP_CACHE_SIZE == 32);
    assert(MAX_ROUTES == 16);
    assert(PMTU_CACHE_SIZE == 32);
}
