/// Regression tests for ticket 17801cc675: off-link ARP cache pollution,
/// stale epochs on eviction and expiry, and the ICMP error-type dispatch.
module netkraft.arp_audit;

import netkraft.net.ipv4.arp : ARP_CACHE_SIZE, ARP_DEFAULT_RETRY_MS, ARP_DEFAULT_TTL_MS, ArpCache;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4RxEvent, Ipv4Stack;
import netkraft.net.ipv4.icmp : ICMP_CODE_FRAG_NEEDED, ICMP_CODE_TTL_EXCEEDED,
    buildIcmpError, isIcmpErrorType;
import netkraft.net.wire.checksum : internetChecksum;
import netkraft.net.wire.endian : writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, ICMP_DEST_UNREACH,
    ICMP_ECHO_REQUEST, ICMP_TIME_EXCEEDED, IPV4_HLEN_MIN,
    IPPROTO_ICMP, IPPROTO_UDP, EthHeader, Ipv4Header, writeEthHeader, writeIpv4Header;
import netkraft.net.wire.slice : MutPacketSlice;

@safe @nogc nothrow:

/// Local host used by every dispatch test in this file.
private immutable ubyte[4] LOCAL_IP = [10, 0, 2, 15];
private immutable ubyte[4] LOCAL_MASK = [255, 255, 255, 0];
private immutable ubyte[4] GW_IP = [10, 0, 2, 2];
private immutable ubyte[6] LOCAL_MAC = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
private immutable ubyte[6] GW_MAC = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];

/// Builds an Ethernet + IPv4 frame into buf and returns its length, or 0
/// when buf is too small. The IPv4 header checksum is written last.
private size_t buildIpFrame(ubyte[] buf, const ref ubyte[6] srcMac,
        const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, ubyte protocol, const(ubyte)[] payload)
{
    size_t total = ETH_HLEN + IPV4_HLEN_MIN + payload.length;
    if (buf.length < total)
        return 0;

    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = srcMac;
    eth.etherType(ETH_P_IP);

    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.dscpEcn = 0;
    ip.totalLength(cast(ushort)(IPV4_HLEN_MIN + payload.length));
    ip.identification(0);
    ip.setFlagsFragOffset(0, 0);
    ip.ttl = 64;
    ip.protocol = protocol;
    ip.checksum(0);
    ip.srcAddr = srcIp;
    ip.dstAddr = dstIp;

    auto s = MutPacketSlice(buf[0 .. total]);
    assert(writeEthHeader(s, eth));
    assert(writeIpv4Header(s, ip));
    assert(s.writeBytes(payload));

    ushort csum = internetChecksum(buf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    writeU16BE(buf[ETH_HLEN + 10 .. ETH_HLEN + 12], csum);
    return total;
}

/// Initializes a stack with a connected /24 route and a default gateway.
private bool initStack(ref Ipv4Stack stack)
{
    Ipv4Config cfg;
    cfg.localIp = LOCAL_IP;
    cfg.netmask = LOCAL_MASK;
    cfg.gateway = GW_IP;
    cfg.localMac = LOCAL_MAC;
    return stack.init(cfg);
}

@("off-link IPv4 source does not evict the on-link gateway from the ARP cache")
unittest
{
    Ipv4Stack stack;
    assert(initStack(stack));

    // Fill the cache with 32 on-link hosts. The gateway is the oldest
    // entry, so it is the first eviction victim if the gate is missing.
    foreach (i; 0 .. ARP_CACHE_SIZE)
    {
        ubyte[4] ip = [10, 0, 2, cast(ubyte)(i + 1)];
        ubyte[6] mac = [0x0A, 0x0B, 0x0C, 0x00, 0x00, cast(ubyte)(i + 1)];
        stack.arp.update(ip, mac, i == 1 ? 100 : 1000); // gateway (10.0.2.2) oldest
    }
    assert(stack.arp.hasEntry(GW_IP));

    // Receive one IPv4 packet from an off-link source destined to us.
    ubyte[1514] rx;
    ubyte[8] payload = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    static immutable ubyte[6] offMac = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x07];
    static immutable ubyte[4] offIp = [203, 0, 113, 9];
    size_t rxLen = buildIpFrame(rx[], offMac, offIp, LOCAL_IP, IPPROTO_UDP, payload[]);
    assert(rxLen > 0);
    auto res = stack.receiveFrame(rx[0 .. rxLen], 2000, rx[]);
    assert(res.event == Ipv4RxEvent.deliverUdp);

    // The gateway survived and the off-link source was not learned.
    ubyte[6] gwMacOut;
    assert(stack.arp.lookup(GW_IP, 2000, gwMacOut));
    assert(gwMacOut == [0x0A, 0x0B, 0x0C, 0x00, 0x00, 2]);
    assert(!stack.arp.hasEntry(offIp));
}

@("on-link IPv4 source still learns even when not cached")
unittest
{
    Ipv4Stack stack;
    assert(initStack(stack));

    static immutable ubyte[4] peerIp = [10, 0, 2, 77]; // on-link, not cached
    static immutable ubyte[6] peerMac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x4D];
    ubyte[1514] rx;
    ubyte[8] payload = [1, 2, 3, 4, 5, 6, 7, 8];
    size_t rxLen = buildIpFrame(rx[], peerMac, peerIp, LOCAL_IP, IPPROTO_UDP, payload[]);
    assert(rxLen > 0);
    assert(stack.arp.hasEntry(peerIp) == false);
    auto res = stack.receiveFrame(rx[0 .. rxLen], 2000, rx[]);
    assert(res.event == Ipv4RxEvent.deliverUdp);

    ubyte[6] macOut;
    assert(stack.arp.hasEntry(peerIp));
    assert(stack.arp.lookup(peerIp, 2000, macOut));
    assert(macOut == peerMac);
}

@("MAC change on the same IP marks changed and bumps the epoch")
unittest
{
    ArpCache c;
    static immutable ubyte[4] ip = [10, 0, 0, 2];
    static immutable ubyte[6] macA = [1, 2, 3, 4, 5, 6];
    static immutable ubyte[6] macB = [1, 2, 3, 4, 5, 7];

    c.update(ip, macA, 100);
    immutable uint g1 = c.generation();
    assert(g1 != 0);
    c.update(ip, macA, 200); // unchanged re-learn: epoch stays
    assert(c.generation() == g1);
    c.update(ip, macB, 300); // MAC change moves the epoch
    assert(c.generation() != g1);
}

@("slot eviction with the same MAC bumps the epoch")
unittest
{
    // The ARP epoch moved only when a reused slot carried a new IP. A
    // same-MAC eviction used to leave the epoch still. [Ticket 17801cc675]
    ArpCache c;
    static immutable ubyte[6] sharedMac = [9, 9, 9, 9, 9, 9];

    foreach (i; 0 .. ARP_CACHE_SIZE)
    {
        ubyte[4] ip = [10, 9, 0, cast(ubyte)(i + 1)];
        c.update(ip, sharedMac, 1000 + i); // entry 0 (10.9.0.1) is oldest
    }
    immutable uint g1 = c.generation();

    ubyte[4] newIp = [10, 9, 0, 33];
    static immutable ubyte[4] oldestIp = [10, 9, 0, 1];
    c.update(newIp, sharedMac, 5000); // evicts 10.9.0.1, MAC unchanged
    assert(c.generation() != g1); // ipAddr change moved the epoch
    assert(c.hasEntry(newIp));
    assert(!c.hasEntry(oldestIp));
}

@("TTL expiry bumps the epoch so cached TX routes notice invalidation")
unittest
{
    ArpCache c;
    static immutable ubyte[4] ip = [10, 0, 0, 5];
    static immutable ubyte[6] mac = [1, 1, 1, 1, 1, 1];

    c.update(ip, mac, 0);
    immutable uint g1 = c.generation();
    c.expire(ARP_DEFAULT_TTL_MS); // reachable -> stale
    assert(c.generation() != g1); // expiry moved the epoch

    ubyte[6] macOut;
    assert(!c.lookup(ip, ARP_DEFAULT_TTL_MS, macOut));
}

@("failed incomplete entry eviction bumps the epoch")
unittest
{
    ArpCache c;
    static immutable ubyte[4] ip = [10, 0, 0, 6];

    c.markIncomplete(ip, 0);
    c.markIncomplete(ip, ARP_DEFAULT_RETRY_MS);
    c.markIncomplete(ip, 2 * ARP_DEFAULT_RETRY_MS); // retries reach maxRetries
    immutable uint g1 = c.generation();

    c.expire(3 * ARP_DEFAULT_RETRY_MS); // incomplete -> empty
    assert(c.generation() != g1); // eviction moved the epoch
    assert(!c.hasEntry(ip));
}

@("isIcmpErrorType recognizes error types and rejects echo")
unittest
{
    assert(isIcmpErrorType(ICMP_DEST_UNREACH)); // 3 Destination Unreachable
    assert(isIcmpErrorType(ICMP_TIME_EXCEEDED)); // 11 Time Exceeded
    assert(isIcmpErrorType(4)); // Source Quench
    assert(isIcmpErrorType(5)); // Redirect
    assert(isIcmpErrorType(12)); // Parameter Problem
    assert(!isIcmpErrorType(ICMP_ECHO_REQUEST)); // 8 Echo Request
    assert(!isIcmpErrorType(0)); // Echo Reply
}

@("ICMP dispatch classifies Destination Unreachable and Time Exceeded")
unittest
{
    Ipv4Stack stack;
    assert(initStack(stack));

    // The quoted original packet whose destination drives the PMTU entry.
    static immutable ubyte[4] EXT_IP = [93, 184, 216, 34];
    ubyte[20] origIp = 0;
    origIp[0] = 0x45; // v4, IHL 5
    writeU16BE(origIp[2 .. 4], 20); // totalLength == header length
    origIp[8] = 64; // ttl
    origIp[9] = 6; // protocol TCP
    origIp[12 .. 16] = LOCAL_IP[];
    origIp[16 .. 20] = EXT_IP[];

    // Destination Unreachable / Fragmentation Needed: dispatch updates PMTU.
    ubyte[64] errBuf;
    size_t errLen;
    assert(buildIcmpError(ICMP_DEST_UNREACH, ICMP_CODE_FRAG_NEEDED, 1400,
            origIp[], errBuf[], errLen));
    ubyte[1514] rx;
    size_t rxLen = buildIpFrame(rx[], GW_MAC, GW_IP, LOCAL_IP, IPPROTO_ICMP, errBuf[0 .. errLen]);
    assert(rxLen > 0);
    auto fragRes = stack.receiveFrame(rx[0 .. rxLen], 1000, rx[]);
    assert(fragRes.event == Ipv4RxEvent.pmtuUpdated);
    assert(fragRes.icmpResult.errorType == ICMP_DEST_UNREACH); // actual error type recognized
    assert(stack.pmtu.getMtu(EXT_IP, 1500, 1000) == 1400); // PMTU lowered from the trace

    // Time Exceeded: dispatch reports an error, not a PMTU update.
    ubyte[64] teBuf;
    size_t teLen;
    assert(buildIcmpError(ICMP_TIME_EXCEEDED, ICMP_CODE_TTL_EXCEEDED, 0, origIp[], teBuf[], teLen));
    rxLen = buildIpFrame(rx[], GW_MAC, GW_IP, LOCAL_IP, IPPROTO_ICMP, teBuf[0 .. teLen]);
    assert(rxLen > 0);
    auto teRes = stack.receiveFrame(rx[0 .. rxLen], 1100, rx[]);
    assert(teRes.event == Ipv4RxEvent.icmpErrorRecv);
    assert(teRes.icmpResult.errorType == ICMP_TIME_EXCEEDED);
}

@("more-specific gateway route inside local subnet does not learn ARP")
unittest
{
    // Ticket 8e943d0e69: a more-specific off-link route inside the local
    // /24 must override config.netmask in isOnLink.
    Ipv4Stack stack;
    assert(initStack(stack));
    static immutable ubyte[4] SUB_NET = [10, 0, 2, 128];
    static immutable ubyte[4] SUB_MASK = [255, 255, 255, 128];
    static immutable ubyte[4] SUB_HOST = [10, 0, 2, 200];
    assert(stack.routes.addRoute(SUB_NET, SUB_MASK, GW_IP, 1));

    ubyte[8] payload = [1, 2, 3, 4, 5, 6, 7, 8];
    ubyte[1514] rx;
    size_t rxLen = buildIpFrame(rx[], GW_MAC, SUB_HOST, LOCAL_IP, IPPROTO_UDP, payload[]);
    assert(rxLen > 0);
    ubyte[1514] tx;
    stack.receiveFrame(rx[0 .. rxLen], 1000, tx[]);

    ubyte[6] mac;
    assert(!stack.arp.lookup(SUB_HOST, 1000, mac));
}
