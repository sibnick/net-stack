/// Receive-side checksum repair for the raw (AF_PACKET) host device
/// [Ticket 5e6d6ed0e7].
///
/// A packet socket queues frames before the kernel finishes transport
/// checksum offload. A locally generated TCP or UDP frame can then reach
/// the stack with only the pseudo-header sum in the checksum field. The
/// sender writes ~tcp_v4_check(len, src, dst, 0) and leaves the segment
/// sum to hardware that never runs. Linux rigs use veth pairs, and a
/// fresh veth carries tx-checksum-ip-generic, so the kernel defers the
/// checksum on every peer frame.
///
/// The wire classifier then drops those segments, and --dev answers ARP
/// and ICMP only. ARP carries no checksum and ICMP checksums always run
/// in software, so both pass. That is the silent TCP and UDP drop of
/// ticket 5e6d6ed0e7.
///
/// The repair is exact, not a bypass. It fires only when a failing
/// checksum equals the unfilled pseudo-header sum, and it completes the
/// checksum the way the NIC would have. A corrupt frame shows a random
/// field value, so the false-fire rate is one in 65 535 at worst. Any
/// other failing frame flows to the stack unchanged, where the
/// classifier drops it.
module netkraft.plat.host.raw_rx;

import netkraft.net.wire.checksum : checksumFold, ipv6PseudoHeaderSum,
    ipv6TransportChecksum, pseudoHeaderSum, transportChecksum;
import netkraft.util.checked : toExact;

@safe @nogc nothrow:

private enum size_t ETH_HLEN = 14;
private enum size_t IPV6_HLEN = 40;
private enum ubyte IPPROTO_TCP = 6;
private enum ubyte IPPROTO_UDP = 17;

/// Repairs one inbound raw-device Ethernet frame in place. Returns true
/// only when the frame changed. Handles IPv4 and IPv6 TCP or UDP frames.
/// Frames that verify, that are fragmented, or that carry any other bad
/// checksum come back untouched.
bool repairDeferredChecksum(ubyte[] frame)
{
    if (frame.length < ETH_HLEN + 20)
        return false;
    if (frame[12] == 0x86 && frame[13] == 0xDD)
        return repairDeferredChecksumV6(frame);
    if (frame[12] != 0x08 || frame[13] != 0x00) // IPv4 only, no VLAN
        return false;
    immutable size_t ihl = cast(size_t)(frame[14] & 0x0F) * 4;
    if (ihl < 20 || frame.length < ETH_HLEN + ihl + 8)
        return false;
    immutable ubyte proto = frame[14 + 9];
    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
        return false;
    immutable ushort total = cast(ushort)(frame[14 + 2] << 8 | frame[14 + 3]);
    if (total < ihl + 8 || ETH_HLEN + total > frame.length)
        return false;
    // A fragment has no usable pseudo-header length. The stack drops
    // fragments, so the repair leaves them alone.
    immutable ushort frag = cast(ushort)(frame[14 + 6] << 8 | frame[14 + 7]);
    if ((frag & 0x3FFF) != 0) // more-fragments set or a nonzero offset
        return false;
    ubyte[4] srcIp = cast(ubyte[4]) frame[14 + 12 .. 14 + 16];
    ubyte[4] dstIp = cast(ubyte[4]) frame[14 + 16 .. 14 + 20];
    ubyte[] l4 = frame[ETH_HLEN + ihl .. ETH_HLEN + total];
    immutable size_t csumOff = proto == IPPROTO_TCP ? 16 : 6;
    if (l4.length < csumOff + 2)
        return false;
    // A valid checksum needs no repair. transportChecksum returns 0
    // only for a frame that already verifies.
    if (transportChecksum(srcIp, dstIp, proto, l4) == 0)
        return false;
    // The deferred form is the plain pseudo-header sum: the kernel
    // stores ~tcp_v4_check(len, src, dst, 0), and tcp_v4_check returns
    // that sum already complemented. checksumFold complements too.
    immutable ushort deferred = cast(ushort)~checksumFold(pseudoHeaderSum(srcIp,
            dstIp, proto, toExact!ushort(l4.length)));
    immutable ushort field = cast(ushort)(l4[csumOff] << 8 | l4[csumOff + 1]);
    if (field != deferred)
        return false; // a real checksum error: the stack drops it
    // Complete the checksum over the segment, then store it. This
    // mirrors the write the offloaded NIC would have made.
    l4[csumOff] = 0;
    l4[csumOff + 1] = 0;
    immutable ushort full = transportChecksum(srcIp, dstIp, proto, l4);
    l4[csumOff] = cast(ubyte)(full >> 8);
    l4[csumOff + 1] = cast(ubyte)(full & 0xFF);
    return true;
}

/// Repairs one inbound IPv6 TCP or UDP frame whose checksum field holds
/// only the unfilled IPv6 pseudo-header sum. [Ticket 8ed5a0d3cc]
private bool repairDeferredChecksumV6(ubyte[] frame)
{
    if (frame.length < ETH_HLEN + IPV6_HLEN + 8)
        return false;
    immutable ubyte nextHdr = frame[ETH_HLEN + 6];
    if (nextHdr != IPPROTO_TCP && nextHdr != IPPROTO_UDP)
        return false;
    immutable ushort payloadLen = cast(ushort)(
        frame[ETH_HLEN + 4] << 8 | frame[ETH_HLEN + 5]);
    if (payloadLen < 8 || ETH_HLEN + IPV6_HLEN + payloadLen > frame.length)
        return false;
    ubyte[16] srcIp = cast(ubyte[16]) frame[ETH_HLEN + 8 .. ETH_HLEN + 24];
    ubyte[16] dstIp = cast(ubyte[16]) frame[ETH_HLEN + 24 .. ETH_HLEN + 40];
    ubyte[] l4 = frame[ETH_HLEN + IPV6_HLEN .. ETH_HLEN + IPV6_HLEN + payloadLen];
    immutable size_t csumOff = nextHdr == IPPROTO_TCP ? 16 : 6;
    if (l4.length < csumOff + 2)
        return false;
    if (ipv6TransportChecksum(srcIp, dstIp, nextHdr, l4) == 0)
        return false;
    immutable ushort deferred = cast(ushort)~checksumFold(
        ipv6PseudoHeaderSum(srcIp, dstIp, nextHdr, cast(uint) l4.length));
    immutable ushort field = cast(ushort)(l4[csumOff] << 8 | l4[csumOff + 1]);
    if (field != deferred)
        return false;
    l4[csumOff] = 0;
    l4[csumOff + 1] = 0;
    immutable ushort full = ipv6TransportChecksum(srcIp, dstIp, nextHdr, l4);
    l4[csumOff] = cast(ubyte)(full >> 8);
    l4[csumOff + 1] = cast(ubyte)(full & 0xFF);
    return true;
}

/// Builds an IPv4 test frame: Ethernet + a 20-byte IPv4 header with the
/// given protocol plus a zero-filled transport header of l4Len bytes.
private ubyte[64] buildFrame(ubyte proto, size_t l4Len)
{
    static immutable ubyte[6] dstMac = [0x02, 0, 0, 0, 0, 1];
    static immutable ubyte[6] srcMac = [0x02, 0, 0, 0, 0, 2];
    static immutable ubyte[4] ipSrc = [10, 91, 0, 1];
    static immutable ubyte[4] ipDst = [10, 91, 0, 2];
    ubyte[64] f = 0;
    f[0 .. 6] = dstMac;
    f[6 .. 12] = srcMac;
    f[12] = 0x08;
    f[13] = 0x00;
    f[14] = 0x45;
    immutable size_t total = 20 + l4Len;
    f[16] = cast(ubyte)(total >> 8);
    f[17] = cast(ubyte)(total & 0xFF);
    f[22] = 64;
    f[23] = proto;
    f[26 .. 30] = ipSrc;
    f[30 .. 34] = ipDst;
    return f;
}

/// Stamps the L4 checksum field the way the kernel stamps a deferred
/// frame: the one's-complement pseudo-header sum on its own.
private void stampDeferred(ubyte[] frame, ubyte proto, size_t l4Len)
{
    immutable size_t csumOff = proto == IPPROTO_TCP ? 16 : 6;
    ubyte[4] srcIp = cast(ubyte[4]) frame[26 .. 30];
    ubyte[4] dstIp = cast(ubyte[4]) frame[30 .. 34];
    ubyte[] l4 = frame[34 .. 34 + l4Len];
    immutable ushort deferred = cast(ushort)~checksumFold(pseudoHeaderSum(srcIp,
            dstIp, proto, toExact!ushort(l4.length)));
    l4[csumOff] = cast(ubyte)(deferred >> 8);
    l4[csumOff + 1] = cast(ubyte)(deferred & 0xFF);
}

@("repair: a TCP frame with a deferred checksum verifies after repair")
unittest
{
    ubyte[64] f = buildFrame(IPPROTO_TCP, 20);
    f[34] = 0x9C; // sport 40000
    f[35] = 0x40;
    f[48] = 0x50; // data offset 5
    f[49] = 0x02; // SYN
    stampDeferred(f[], IPPROTO_TCP, 20);
    assert(repairDeferredChecksum(f[]));
    ubyte[4] srcIp = cast(ubyte[4]) f[26 .. 30];
    ubyte[4] dstIp = cast(ubyte[4]) f[30 .. 34];
    assert(transportChecksum(srcIp, dstIp, IPPROTO_TCP, f[34 .. 54]) == 0);
    // A repaired frame is valid, so a second pass reports no change.
    assert(!repairDeferredChecksum(f[]));
}

@("repair: a UDP datagram with a deferred checksum verifies after repair")
unittest
{
    ubyte[64] f = buildFrame(IPPROTO_UDP, 12);
    f[34] = 0x9C; // sport 40000
    f[35] = 0x40;
    f[36] = 0;
    f[37] = 7; // dport 7
    f[38] = 0;
    f[39] = 12; // udp length
    f[40] = 'e';
    f[41] = 'c';
    stampDeferred(f[], IPPROTO_UDP, 12);
    assert(repairDeferredChecksum(f[]));
    ubyte[4] srcIp = cast(ubyte[4]) f[26 .. 30];
    ubyte[4] dstIp = cast(ubyte[4]) f[30 .. 34];
    assert(transportChecksum(srcIp, dstIp, IPPROTO_UDP, f[34 .. 46]) == 0);
}

@("repair: a real Linux 6.8 SYN with a deferred checksum verifies after repair")
unittest
{
    // Captured on the nk0 leg of the ticket repro (rootless veth rig,
    // Linux 6.8) on 2026-12-31. The field 0x14e7 is the pseudo-header
    // sum of 10.91.0.1 -> 10.91.0.2, segment 40 bytes. Before this
    // module the stack dropped this frame: no SYN-ACK, no RST.
    ubyte[74] f = cast(ubyte[74]) x"da34b99322525a9a7563cfd808004500003c1e514000400607b30a5b00010a5b0002c0ca000717702c8200000000a002faf014e70000020405b40402080a106e8a9f0000000001030307";
    assert(repairDeferredChecksum(f[]));
    ubyte[4] srcIp = cast(ubyte[4]) f[26 .. 30];
    ubyte[4] dstIp = cast(ubyte[4]) f[30 .. 34];
    assert(transportChecksum(srcIp, dstIp, 6, f[34 .. 74]) == 0);
    assert(!repairDeferredChecksum(f[]));
}

@("repair: other frames pass through untouched")
unittest
{
    static immutable ubyte[4] ipSrc = [10, 91, 0, 1];
    static immutable ubyte[4] ipDst = [10, 91, 0, 2];
    ubyte[4] srcIp = ipSrc;
    ubyte[4] dstIp = ipDst;

    // A genuinely corrupt TCP checksum keeps its bytes.
    ubyte[64] bad = buildFrame(IPPROTO_TCP, 20);
    bad[48] = 0x50;
    stampDeferred(bad[], IPPROTO_TCP, 20);
    bad[50] ^= 0xFF; // break the field away from the deferred form
    ubyte[64] badSaved = bad;
    assert(!repairDeferredChecksum(bad[]));
    assert(bad == badSaved);

    // A fragmented frame keeps its bytes even in the deferred form.
    ubyte[64] frag = buildFrame(IPPROTO_TCP, 20);
    frag[20] = 0x20; // more fragments
    stampDeferred(frag[], IPPROTO_TCP, 20);
    ubyte[64] fragSaved = frag;
    assert(!repairDeferredChecksum(frag[]));
    assert(frag == fragSaved);

    // An ICMP frame is out of scope.
    ubyte[64] icmp = buildFrame(1, 8);
    ubyte[64] icmpSaved = icmp;
    assert(!repairDeferredChecksum(icmp[]));
    assert(icmp == icmpSaved);

    // A valid TCP frame is out of scope too.
    ubyte[64] ok = buildFrame(IPPROTO_TCP, 20);
    ok[48] = 0x50;
    ubyte[] okL4 = ok[34 .. 54];
    immutable ushort csum = transportChecksum(srcIp, dstIp, IPPROTO_TCP, okL4);
    okL4[16] = cast(ubyte)(csum >> 8);
    okL4[17] = cast(ubyte)(csum & 0xFF);
    ubyte[64] okSaved = ok;
    assert(!repairDeferredChecksum(ok[]));
    assert(ok == okSaved);
}

@("repair: IPv6 TCP and UDP frames with deferred checksums verify after repair")
unittest
{
    static ubyte[96] buildFrameV6(ubyte nextHdr, size_t l4Len)
    {
        ubyte[96] f = 0;
        f[12] = 0x86;
        f[13] = 0xDD;
        f[ETH_HLEN] = 0x60;
        f[ETH_HLEN + 4] = cast(ubyte)(l4Len >> 8);
        f[ETH_HLEN + 5] = cast(ubyte)(l4Len & 0xFF);
        f[ETH_HLEN + 6] = nextHdr;
        f[ETH_HLEN + 7] = 64;
        // 2001:db8::1 -> 2001:db8::2
        static immutable ubyte[4] pfx = [0x20, 0x01, 0x0d, 0xb8];
        f[ETH_HLEN + 8 .. ETH_HLEN + 12] = pfx[];
        f[ETH_HLEN + 23] = 1;
        f[ETH_HLEN + 24 .. ETH_HLEN + 28] = pfx[];
        f[ETH_HLEN + 39] = 2;
        return f;
    }

    ubyte[96] tcp6 = buildFrameV6(IPPROTO_TCP, 20);
    tcp6[ETH_HLEN + IPV6_HLEN + 12] = 0x50;
    tcp6[ETH_HLEN + IPV6_HLEN + 13] = 0x02;
    ubyte[16] src6 = cast(ubyte[16]) tcp6[ETH_HLEN + 8 .. ETH_HLEN + 24];
    ubyte[16] dst6 = cast(ubyte[16]) tcp6[ETH_HLEN + 24 .. ETH_HLEN + 40];
    immutable ushort tcpDef = cast(ushort)~checksumFold(
        ipv6PseudoHeaderSum(src6, dst6, IPPROTO_TCP, 20));
    tcp6[ETH_HLEN + IPV6_HLEN + 16] = cast(ubyte)(tcpDef >> 8);
    tcp6[ETH_HLEN + IPV6_HLEN + 17] = cast(ubyte)(tcpDef & 0xFF);
    assert(repairDeferredChecksum(tcp6[0 .. ETH_HLEN + IPV6_HLEN + 20]));
    assert(ipv6TransportChecksum(src6, dst6, IPPROTO_TCP,
            tcp6[ETH_HLEN + IPV6_HLEN .. ETH_HLEN + IPV6_HLEN + 20]) == 0);
    assert(!repairDeferredChecksum(tcp6[0 .. ETH_HLEN + IPV6_HLEN + 20]));

    ubyte[96] udp6 = buildFrameV6(IPPROTO_UDP, 12);
    udp6[ETH_HLEN + IPV6_HLEN + 3] = 7;
    udp6[ETH_HLEN + IPV6_HLEN + 5] = 12;
    udp6[ETH_HLEN + IPV6_HLEN + 6] = 0;
    udp6[ETH_HLEN + IPV6_HLEN + 8] = 'o';
    udp6[ETH_HLEN + IPV6_HLEN + 9] = 'k';
    immutable ushort udpDef = cast(ushort)~checksumFold(
        ipv6PseudoHeaderSum(src6, dst6, IPPROTO_UDP, 12));
    udp6[ETH_HLEN + IPV6_HLEN + 6] = cast(ubyte)(udpDef >> 8);
    udp6[ETH_HLEN + IPV6_HLEN + 7] = cast(ubyte)(udpDef & 0xFF);
    assert(repairDeferredChecksum(udp6[0 .. ETH_HLEN + IPV6_HLEN + 12]));
    assert(ipv6TransportChecksum(src6, dst6, IPPROTO_UDP,
            udp6[ETH_HLEN + IPV6_HLEN .. ETH_HLEN + IPV6_HLEN + 12]) == 0);
}
