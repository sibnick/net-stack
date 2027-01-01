/// Audit regression tests for netkraft.net.classify (ticket 56ec4bfb84).
///
/// Covers the UDP/QUIC slice clamps to the IPv4 and UDP header lengths
/// and the PolicyStats.synCookieInvalid counter.
module netkraft.classify_audit;

import netkraft.net.classify : ClassifyVerdict, PolicyState, UDP_TOKEN_LEN,
    buildStatelessQuicRetryFrame, classifyPacket, generateSynCookie, writeUdpToken;
import netkraft.net.flow_table : FlowTuple;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, ETH_P_IPV6, IPV4_HLEN_MIN, IPPROTO_TCP,
    IPPROTO_UDP, TCP_ACK, TCP_FIN, TCP_HLEN_MIN, UDP_HLEN, EthHeader, Ipv4Header, TcpHeader,
    UdpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader, writeUdpHeader;
import netkraft.net.wire.ipv6 : IPV6_HLEN, Ipv6Header, writeIpv6Header;
import netkraft.net.wire.slice : MutPacketSlice;

@safe @nogc nothrow:

private enum size_t L4_OFF = ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN; // 42

// Padding past the declared UDP length: four SCID body bytes plus a
// zero token-length varint, a valid QUIC Initial parse continuation.
private static immutable ubyte[5] QUIC_TRAILING = [0x41, 0x42, 0x43, 0x44, 0x00];

private void writeUdpPacketHeader(ubyte[] buf, const ref ubyte[4] srcIp,
        ushort sport, const ref ubyte[4] dstIp, ushort dport,
        ushort ipTotalField, ushort udpLenField)
{
    EthHeader eh;
    eh.dstMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    eh.srcMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    eh.etherType(ETH_P_IP);
    auto es = MutPacketSlice(buf[0 .. ETH_HLEN]);
    assert(writeEthHeader(es, eh));

    Ipv4Header ih;
    ih.setVersionIhl(4, 5);
    ih.totalLength(ipTotalField);
    ih.ttl = 64;
    ih.protocol = IPPROTO_UDP;
    ih.srcAddr = srcIp;
    ih.dstAddr = dstIp;
    auto is_ = MutPacketSlice(buf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    assert(writeIpv4Header(is_, ih));
    import netkraft.net.wire.checksum : internetChecksum;
    import netkraft.net.wire.endian : writeU16BE;

    writeU16BE(buf[ETH_HLEN + 10 .. ETH_HLEN + 12],
            internetChecksum(buf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));

    UdpHeader uh;
    uh.srcPort(sport);
    uh.dstPort(dport);
    uh.length(udpLenField);
    uh.checksum(0);
    auto us = MutPacketSlice(buf[ETH_HLEN + IPV4_HLEN_MIN .. L4_OFF]);
    assert(writeUdpHeader(us, uh));
}

/// Writes a QUIC Long Header Initial prefix into buf[L4_OFF ..]. The
/// declared UDP payload is 7 bytes: header, version, zero DCID length,
/// and the SCID length byte. `trailing` bytes sit past the declared
/// length as padding. A trailing sequence of four SCID body bytes plus
/// a zero token-length varint is a valid parse continuation: only a
/// parser that ignores uh.length() consumes it. Returns the wire length.
private size_t writeQuicInitialFrame(ubyte[] buf, const ref ubyte[4] srcIp,
        ushort sport, const ref ubyte[4] dstIp, ushort dport, ubyte scidLen,
        const(ubyte)[] trailing)
{
    immutable size_t declaredLen = 7; // 0xC0 + version(4) + dcidLen + scidLen
    immutable ushort udpLenField = cast(ushort)(UDP_HLEN + declaredLen);
    writeUdpPacketHeader(buf, srcIp, sport, dstIp, dport,
            cast(ushort)(IPV4_HLEN_MIN + udpLenField), udpLenField);
    buf[L4_OFF] = 0xC0; // Long Header, Initial type
    buf[L4_OFF + 1] = 0;
    buf[L4_OFF + 2] = 0;
    buf[L4_OFF + 3] = 0;
    buf[L4_OFF + 4] = 1; // version 1
    buf[L4_OFF + 5] = 0; // zero-length DCID
    buf[L4_OFF + 6] = scidLen;
    foreach (i, b; trailing)
        buf[L4_OFF + declaredLen + i] = b;
    return L4_OFF + declaredLen + trailing.length;
}

private size_t buildAckFrame(ubyte[] buf, const ref ubyte[4] srcIp, ushort sport,
        const ref ubyte[4] dstIp, ushort dport, uint seq, uint ack, ubyte flags = TCP_ACK)
{
    immutable size_t total = ETH_HLEN + IPV4_HLEN_MIN + 20;
    EthHeader eh;
    eh.etherType(ETH_P_IP);
    auto es = MutPacketSlice(buf[0 .. ETH_HLEN]);
    assert(writeEthHeader(es, eh));

    Ipv4Header ih;
    ih.setVersionIhl(4, 5);
    ih.totalLength(cast(ushort)(IPV4_HLEN_MIN + 20));
    ih.ttl = 64;
    ih.protocol = IPPROTO_TCP;
    ih.srcAddr = srcIp;
    ih.dstAddr = dstIp;
    auto is_ = MutPacketSlice(buf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    assert(writeIpv4Header(is_, ih));
    import netkraft.net.wire.checksum : internetChecksum;
    import netkraft.net.wire.endian : writeU16BE;

    writeU16BE(buf[ETH_HLEN + 10 .. ETH_HLEN + 12],
            internetChecksum(buf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));

    TcpHeader th;
    th.srcPort(sport);
    th.dstPort(dport);
    th.setDataOffset(5);
    th.flags = flags;
    th.seqNum(seq);
    th.ackNum(ack);
    auto ts = MutPacketSlice(buf[ETH_HLEN + IPV4_HLEN_MIN .. total]);
    assert(writeTcpHeader(ts, th));
    return total;
}

// v6 twin of buildAckFrame for the classify v6 cookie branch. The
// classifier checks no transport checksum, so the checksum stays zero.
private size_t buildAckFrame6(ubyte[] buf, const ref ubyte[16] srcIp, ushort sport,
        const ref ubyte[16] dstIp, ushort dport, uint seq, uint ack, ubyte flags = TCP_ACK)
{
    immutable size_t total = ETH_HLEN + IPV6_HLEN + TCP_HLEN_MIN;
    EthHeader eh;
    eh.etherType(ETH_P_IPV6);
    auto es = MutPacketSlice(buf[0 .. ETH_HLEN]);
    assert(writeEthHeader(es, eh));

    Ipv6Header ip6;
    ip6.setVerTcFlow(6, 0, 0);
    ip6.payloadLength = TCP_HLEN_MIN;
    ip6.nextHeader = IPPROTO_TCP;
    ip6.hopLimit = 64;
    ip6.srcAddr = srcIp;
    ip6.dstAddr = dstIp;
    auto is_ = MutPacketSlice(buf[ETH_HLEN .. ETH_HLEN + IPV6_HLEN]);
    assert(writeIpv6Header(is_, ip6));

    TcpHeader th;
    th.srcPort(sport);
    th.dstPort(dport);
    th.setDataOffset(5);
    th.flags = flags;
    th.seqNum(seq);
    th.ackNum(ack);
    auto ts = MutPacketSlice(buf[ETH_HLEN + IPV6_HLEN .. total]);
    assert(writeTcpHeader(ts, th));
    return total;
}

@("classifyPacket clamps UDP payload: token bytes in Ethernet padding are no token")
unittest
{
    static PolicyState p;
    p = PolicyState.init;
    p.udpTokenEnabled = true;
    static immutable ubyte[16] key = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
    ];
    p.installKey(1, key);

    static immutable ubyte[4] srcIp = [10, 0, 2, 2];
    static immutable ubyte[4] dstIp = [10, 0, 2, 15];
    auto tuple = FlowTuple.fromBytes(dstIp, 7777, srcIp, 40000, IPPROTO_UDP);

    // Empty UDP payload (uh.length == 8). A full valid token sits in
    // the trailing pad from the first payload offset: a parser that
    // peeks past uh.length() authenticates it and promotes the frame.
    ubyte[64] frame;
    writeUdpPacketHeader(frame[], srcIp, 40000, dstIp, 7777,
            cast(ushort)(IPV4_HLEN_MIN + UDP_HLEN), UDP_HLEN);
    assert(writeUdpToken(frame[L4_OFF .. L4_OFF + UDP_TOKEN_LEN], tuple,
            ClassifyVerdict.high, 1, 100, key));
    immutable size_t wireLen = L4_OFF + UDP_TOKEN_LEN + 2; // pad past the token

    // Token clamp keeps the verdict at low (token enabled, no token)
    // and touches no token counter.
    assert(classifyPacket(p, frame[0 .. wireLen], wireLen, 105_000) == ClassifyVerdict.low);
    assert(p.stats.tokenValid == 0);
    assert(p.stats.tokenInvalid == 0);
}

@("classifyPacket drops a UDP length past the IPv4 payload end")
unittest
{
    static PolicyState p;
    p = PolicyState.init;
    p.quicEnabled = true;
    p.quicPort = 0;

    static immutable ubyte[4] srcIp = [10, 0, 2, 2];
    static immutable ubyte[4] dstIp = [10, 0, 2, 15];

    // uh.length claims 7 QUIC bytes but the IPv4 total leaves no UDP
    // payload at all. The frame must drop, not parse the padding.
    ubyte[64] frame;
    immutable size_t wireLen = writeQuicInitialFrame(frame[], srcIp, 40000,
            dstIp, 443, 4, QUIC_TRAILING[]);
    writeUdpPacketHeader(frame[], srcIp, 40000, dstIp, 443,
            cast(ushort)(IPV4_HLEN_MIN + UDP_HLEN), cast(ushort)(UDP_HLEN + 7));

    assert(classifyPacket(p, frame[0 .. wireLen], wireLen, 5_000) == ClassifyVerdict.drop);
    assert(p.stats.quicDcidValid == 0);
    assert(p.stats.quicRetryValid == 0);
}

@("classifyPacket clamps QUIC payload to uh.length: SCID bytes in padding are not read")
unittest
{
    static PolicyState p;
    p = PolicyState.init;
    p.quicEnabled = true;
    p.quicPort = 443;

    static immutable ubyte[4] srcIp = [10, 0, 2, 2];
    static immutable ubyte[4] dstIp = [10, 0, 2, 15];

    // Declared payload ends at the SCID length byte. The SCID body and
    // the token-length varint live only in the pad: clamped, the Initial
    // parse fails and the frame drops. Without the clamp the parse
    // succeeds and the frame classifies as normal Initial traffic.
    ubyte[64] frame;
    immutable size_t wireLen = writeQuicInitialFrame(frame[], srcIp, 40000,
            dstIp, 443, 4, QUIC_TRAILING[]);
    assert(classifyPacket(p, frame[0 .. wireLen], wireLen, 5_000) == ClassifyVerdict.drop);
}

@("buildStatelessQuicRetryFrame clamps the Initial payload to uh.length")
unittest
{
    static PolicyState p;
    p = PolicyState.init;
    p.quicPort = 443;
    static immutable ubyte[16] key = [
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c,
        0x2d, 0x2e, 0x2f, 0x30
    ];
    p.installKey(1, key);

    static immutable ubyte[4] srcIp = [10, 0, 2, 2];
    static immutable ubyte[4] dstIp = [10, 0, 2, 15];
    ubyte[1300] frame;
    ubyte[128] retryBuf;

    // SCID body only in padding: the clamped parse fails, no Retry.
    // Without the clamp the padding parses and a Retry goes out.
    immutable size_t wireLen = writeQuicInitialFrame(frame[], srcIp, 40000,
            dstIp, 443, 4, QUIC_TRAILING[]);
    assert(buildStatelessQuicRetryFrame(p, frame[0 .. wireLen], 5_000, retryBuf[]) == 0);
    assert(p.stats.quicRetrySent == 0);

    // Positive control: an honest 1200-byte Initial with scidLen 0 whose declared
    // UDP length includes the token-length varint produces a Retry.
    writeQuicInitialFrame(frame[], srcIp, 40000, dstIp, 443, 0, null);
    frame[L4_OFF + 7] = 0; // token-length varint 0, inside the payload
    immutable size_t honestPayload = 1200;
    frame[L4_OFF + 8 .. L4_OFF + honestPayload] = 0;
    immutable size_t honestLen = L4_OFF + honestPayload;
    writeUdpPacketHeader(frame[], srcIp, 40000, dstIp, 443,
            cast(ushort)(IPV4_HLEN_MIN + UDP_HLEN + honestPayload),
            cast(ushort)(UDP_HLEN + honestPayload));
    assert(buildStatelessQuicRetryFrame(p, frame[0 .. honestLen], 5_000, retryBuf[]) > 0);
    assert(p.stats.quicRetrySent == 1);
}

@("classifyPacket counts synCookieInvalid on a failed cookie and keeps valid cookies clean")
unittest
{
    static PolicyState p;
    p = PolicyState.init;
    p.synCookieEnabled = true;
    p.setLoadLevel(2);
    static immutable ubyte[16] key = [
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c,
        0x3d, 0x3e, 0x3f, 0x40
    ];
    p.installKey(9, key);

    static immutable ubyte[4] srcIp = [10, 0, 2, 2];
    static immutable ubyte[4] dstIp = [10, 0, 2, 15];
    immutable uint clientIsn = 1234567U;

    // Pure ACK with a made-up cookie: verification fails, invalid rises.
    ubyte[128] frame;
    immutable size_t len = buildAckFrame(frame[], srcIp, 50000, dstIp, 80,
            clientIsn + 1U, 0xDEADBEEFU + 1U);
    assert(classifyPacket(p, frame[0 .. len], len, 1_000) == ClassifyVerdict.normal);
    assert(p.stats.synCookieInvalid == 1);
    assert(p.stats.synCookieValid == 0);

    // Same ACK with a cookie the policy generated: valid rises, invalid stays.
    auto tuple = FlowTuple.fromBytes(dstIp, 80, srcIp, 50000, IPPROTO_TCP);
    uint cookieIsn;
    assert(generateSynCookie(p, tuple, clientIsn, 1460, 1_000, cookieIsn));
    buildAckFrame(frame[], srcIp, 50000, dstIp, 80, clientIsn + 1U, cookieIsn + 1U);
    assert(classifyPacket(p, frame[0 .. len], len, 1_000) == ClassifyVerdict.high);
    assert(p.stats.synCookieValid == 1);
    assert(p.stats.synCookieInvalid == 1);
}

@("classifyPacket skips FIN-bearing ACKs in the cookie counters (v4 and v6)")
unittest
{
    // Ticket ead1c4c2e8: the socket-layer cookie gate requires !isFin,
    // so an ACK+FIN segment is a flag-mix input answered with a reset,
    // never a cookie completion attempt. The classifier counters must
    // agree: no increment for the mix, unchanged meaning otherwise.
    static PolicyState p;
    p = PolicyState.init;
    p.synCookieEnabled = true;
    p.setLoadLevel(2);
    static immutable ubyte[16] key = [
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c,
        0x3d, 0x3e, 0x3f, 0x40
    ];
    p.installKey(9, key);

    static immutable ubyte[4] srcIp = [10, 0, 2, 2];
    static immutable ubyte[4] dstIp = [10, 0, 2, 15];
    static immutable ubyte[16] srcIp6 = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
    ];
    static immutable ubyte[16] dstIp6 = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    ];

    // v4 ACK+FIN with a made-up cookie: silent counter, normal verdict.
    ubyte[128] frame;
    size_t len = buildAckFrame(frame[], srcIp, 50001, dstIp, 80, 900_001U,
            0xDEADBEEFU + 1U, TCP_ACK | TCP_FIN);
    assert(classifyPacket(p, frame[0 .. len], len, 1_000) == ClassifyVerdict.normal);
    assert(p.stats.synCookieInvalid == 0);
    assert(p.stats.synCookieValid == 0);

    // v6 ACK+FIN: same rule on the v6 branch.
    len = buildAckFrame6(frame[], srcIp6, 50002, dstIp6, 80, 900_002U,
            0xFEEDFACEU + 1U, TCP_ACK | TCP_FIN);
    assert(classifyPacket(p, frame[0 .. len], len, 1_000) == ClassifyVerdict.normal);
    assert(p.stats.synCookieInvalid == 0);
    assert(p.stats.synCookieValid == 0);

    // The counter keeps its meaning: a pure ACK with no accepted cookie
    // still counts exactly one invalid attempt on each family.
    len = buildAckFrame(frame[], srcIp, 50001, dstIp, 80, 900_001U, 0xDEADBEEFU + 1U);
    assert(classifyPacket(p, frame[0 .. len], len, 1_000) == ClassifyVerdict.normal);
    assert(p.stats.synCookieInvalid == 1);
    len = buildAckFrame6(frame[], srcIp6, 50002, dstIp6, 80, 900_002U, 0xFEEDFACEU + 1U);
    assert(classifyPacket(p, frame[0 .. len], len, 1_000) == ClassifyVerdict.normal);
    assert(p.stats.synCookieInvalid == 2);
}
