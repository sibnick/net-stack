// Security pattern pins for the 2026-12 stack evaluation
// (wiki Security-Vuln-Eval-2026-12). One section per fix ticket:
// RFC 1948 keyed ISN (3d4afcaed1), RFC 5927 PMTU quote validation
// (3610db37d5), RFC 6864 zero TX Identification (f8518e704f), ICMP
// and ICMPv6 echo reply budgets (3294993c24), and RFC 5961
// per-connection challenge-ACK throttling (b95ce8f8d8). The final
// section carries the pattern pins of ticket d9a3da2cd1: ICMP
// redirects, ghost ACK range, deep ext-header chains, IPv4 options,
// cookie replay, fragment policy, URG policy, and the SACK shape.
module netkraft.security_pins_2026_12;

import netkraft.net.classify : PolicyState, SYN_COOKIE_EPOCH_MS, computeKeyedIsn;
import netkraft.net.flow_table : FlowTuple;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4RxEvent, Ipv4Stack;
import netkraft.net.ipv4.icmp : ICMP_CODE_FRAG_NEEDED, ICMP_CODE_PORT_UNREACH;
import netkraft.net.ipv4.pmtu : IPV4_MIN_MTU;
import netkraft.net.ipv6.dispatch : Ipv6Config, Ipv6RxEvent, Ipv6Stack;
import netkraft.net.tcp.endpoint : TcpEndpoint;
import netkraft.net.tcp.options : MAX_SACK_BLOCKS;
import netkraft.net.tcp.sack : SackScoreboard;
import netkraft.net.udp.endpoint : UdpEndpoint;
import netkraft.net.wire.checksum : icmpv6Checksum, internetChecksum,
    ipv6TransportChecksum, tcpChecksum;
import netkraft.net.wire.endian : writeU16BE, writeU32BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, ETH_P_IPV6, EthHeader, ICMP_DEST_UNREACH, ICMP_ECHO_REPLY,
    ICMP_ECHO_REQUEST, IPPROTO_ICMP, IPV4_HLEN_MIN, IPPROTO_TCP, IPPROTO_UDP,
    Ipv4Header, TCP_ACK, TCP_HLEN_MIN, TCP_PSH,
    TCP_RST, TCP_SYN, TCP_URG, TcpHeader, parseIpv4Header, parseTcpHeader,
    writeEthHeader, writeIpv4Header, writeTcpHeader;
import netkraft.net.wire.ipv6 : ExtHdrVerdict, ICMPV6_DEST_UNREACH, ICMPV6_ECHO_REPLY,
    ICMPV6_ECHO_REQUEST, ICMPV6_PACKET_TOO_BIG, ICMPV6_PARAM_PROBLEM,
    ICMPV6_PP_UNKNOWN_OPT, IPPROTO_DSTOPTS, IPPROTO_FRAGMENT,
    IPPROTO_ICMPV6, IPV6_HLEN, IPV6_MAX_EXT_HEADERS, IPV6_MIN_MTU, Ipv6Header,
    walkIpv6ExtHeaders, writeIpv6Header;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;
import netkraft.posix.socket;

@safe @nogc nothrow:

private immutable ubyte[4] LOCAL_IP = [10, 0, 2, 15];
private immutable ubyte[6] LOCAL_MAC = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
private immutable ubyte[4] PEER_IP = [10, 0, 2, 2];
private immutable ubyte[6] PEER_MAC = [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC];
private static immutable ubyte[16] LOCAL_IP6 = [
    0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
];
private static immutable ubyte[16] PEER_IP6 = [
    0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
];
private static immutable ubyte[16] ISN_KEY = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
    0x0D, 0x0E, 0x0F, 0x10
];

// ---------------------------------------------------------------------------
// Shared frame helpers
// ---------------------------------------------------------------------------

/// Builds one Ethernet/IPv4/TCP frame with correct IPv4 and TCP
/// checksums. Port and sequence fields are caller-chosen.
private size_t makeTcpFrame(const ref ubyte[4] srcIp, ushort srcPort,
        const ref ubyte[4] dstIp, ushort dstPort, uint seq, uint ack, ubyte flags,
        ushort window, ubyte[] frame)
{
    immutable size_t totalLen = IPV4_HLEN_MIN + TCP_HLEN_MIN;
    immutable size_t frameLen = ETH_HLEN + totalLen;
    if (frame.length < frameLen)
        return 0;
    frame[0 .. frameLen] = 0;

    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IP);

    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.totalLength(cast(ushort) totalLen);
    ip.ttl = 64;
    ip.protocol = IPPROTO_TCP;
    ip.srcAddr = srcIp;
    ip.dstAddr = dstIp;

    TcpHeader th;
    th.srcPort(srcPort);
    th.dstPort(dstPort);
    th.seqNum(seq);
    th.ackNum(ack);
    th.setDataOffset(5);
    th.flags = flags;
    th.window(window);
    th.checksum(0);

    auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV4_HLEN_MIN]);
    assert(writeEthHeader(fs, eth) && writeIpv4Header(fs, ip));
    immutable size_t off = ETH_HLEN + IPV4_HLEN_MIN;
    auto ts = MutPacketSlice(frame[off .. off + TCP_HLEN_MIN]);
    assert(writeTcpHeader(ts, th));
    writeU16BE(frame[off + 16 .. off + 18], tcpChecksum(srcIp, dstIp,
            frame[off .. off + TCP_HLEN_MIN]));
    writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12], internetChecksum(frame[ETH_HLEN .. off]));
    return frameLen;
}

/// Builds one Ethernet/IPv4/TCP frame that carries payload bytes after
/// the 20-byte header. Checksums cover the payload.
private size_t makeTcpDataFrame(const ref ubyte[4] srcIp, ushort srcPort,
        const ref ubyte[4] dstIp, ushort dstPort, uint seq, uint ack, ubyte flags,
        ushort window, const(ubyte)[] payload, ubyte[] frame)
{
    immutable size_t tcpLen = TCP_HLEN_MIN + payload.length;
    immutable size_t totalLen = IPV4_HLEN_MIN + tcpLen;
    immutable size_t frameLen = ETH_HLEN + totalLen;
    if (frame.length < frameLen)
        return 0;
    frame[0 .. frameLen] = 0;

    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IP);

    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.totalLength(cast(ushort) totalLen);
    ip.ttl = 64;
    ip.protocol = IPPROTO_TCP;
    ip.srcAddr = srcIp;
    ip.dstAddr = dstIp;

    TcpHeader th;
    th.srcPort(srcPort);
    th.dstPort(dstPort);
    th.seqNum(seq);
    th.ackNum(ack);
    th.setDataOffset(5);
    th.flags = flags;
    th.window(window);
    th.checksum(0);

    auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV4_HLEN_MIN]);
    assert(writeEthHeader(fs, eth) && writeIpv4Header(fs, ip));
    immutable size_t off = ETH_HLEN + IPV4_HLEN_MIN;
    auto ts = MutPacketSlice(frame[off .. off + TCP_HLEN_MIN]);
    assert(writeTcpHeader(ts, th));
    frame[off + TCP_HLEN_MIN .. off + tcpLen] = payload[];
    writeU16BE(frame[off + 16 .. off + 18], tcpChecksum(srcIp, dstIp, frame[off .. off + tcpLen]));
    writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12], internetChecksum(frame[ETH_HLEN .. off]));
    return frameLen;
}

/// Parses the TCP header of a stack-emitted Ethernet frame.
private TcpHeader parseTxTcp(const(ubyte)[] frame)
{
    assert(frame.length >= ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN);
    PacketSlice ps = PacketSlice(frame[ETH_HLEN + IPV4_HLEN_MIN .. $]);
    TcpHeader th;
    assert(parseTcpHeader(ps, th));
    return th;
}

/// Parses the IPv4 header of a stack-emitted Ethernet frame.
private Ipv4Header parseTxIpv4(const(ubyte)[] frame)
{
    assert(frame.length >= ETH_HLEN + IPV4_HLEN_MIN);
    PacketSlice ps = PacketSlice(frame[ETH_HLEN .. $]);
    Ipv4Header ip;
    assert(parseIpv4Header(ps, ip));
    return ip;
}

/// Drives a full passive handshake from the peer and reports the child
/// ISN carried by the SYN,ACK reply.
private uint handshakeIss(ref SocketTable tbl, ushort peerPort, uint peerSeq,
        ulong nowMs, ubyte[] tx)
{
    ubyte[1514] rx;
    size_t n = makeTcpFrame(PEER_IP, peerPort, LOCAL_IP, 8080, peerSeq, 0, TCP_SYN, 16384, rx[]);
    assert(n > 0);
    size_t txLen = tbl.ingest(rx[0 .. n], nowMs, tx);
    assert(txLen > 0);
    TcpHeader sa = parseTxTcp(tx[0 .. txLen]);
    assert(sa.isSyn() && sa.isAck());
    immutable uint iss = sa.seqNum();
    n = makeTcpFrame(PEER_IP, peerPort, LOCAL_IP, 8080, peerSeq + 1, iss + 1, TCP_ACK, 16384, rx[]);
    assert(n > 0);
    assert(tbl.ingest(rx[0 .. n], nowMs + 1, tx) == 0);
    return iss;
}

/// Table plus policy fixture. attachKey false leaves the policy with
/// no installed key, and attachPolicy false leaves the table keyless
/// like the trace replay harness.
private struct SecEnv
{
@safe @nogc nothrow:
    Ipv4Stack stack;
    UdpEndpoint udp;
    TcpEndpoint tcp;
    PolicyState policy;
    SocketTable tbl;
    int listenFd = -1;

    bool setup(bool attachPolicy, bool attachKey)
    {
        Ipv4Config cfg;
        cfg.localIp = LOCAL_IP;
        cfg.netmask = [255, 255, 255, 0];
        cfg.gateway = PEER_IP;
        cfg.localMac = LOCAL_MAC;
        if (!stack.init(cfg))
            return false;
        stack.arp.update(LOCAL_IP, LOCAL_MAC, 1);
        stack.arp.update(PEER_IP, PEER_MAC, 1);
        if (attachKey)
            policy.installKey(1, ISN_KEY, 0);
        if (attachPolicy)
            tbl.attachPolicy(&policy);
        return tbl.link(&stack, &udp, &tcp);
    }

    /// One LISTEN socket on port 8080 bound to the local address.
    int listenLocal()
    {
        int srv = tbl.socket(SocketType.stream);
        assert(srv >= 0);
        assert(tbl.bind(srv, LOCAL_IP, 8080) == SocketError.ok);
        assert(tbl.listen(srv, 4) == SocketError.ok);
        listenFd = srv;
        return srv;
    }
}

// ---------------------------------------------------------------------------
// Ticket 3d4afcaed1: RFC 1948 keyed ISN replaces the +1000 counter
// ---------------------------------------------------------------------------

@("ISN: sequential handshakes to one listener show no fixed +1000 delta")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);

    ubyte[1514] tx;
    immutable uint iss1 = handshakeIss(e.tbl, 51000, 1000, 500, tx[]);
    immutable uint iss2 = handshakeIss(e.tbl, 51001, 2000, 500, tx[]);
    assert(iss2 != iss1);
    assert(cast(uint)(iss2 - iss1) != 1000u);
    // The counter path stepped once per handshake by exactly 1000.
    // Keyed output must not repeat that step on any of three draws.
    immutable uint iss3 = handshakeIss(e.tbl, 51002, 3000, 500, tx[]);
    assert(cast(uint)(iss3 - iss2) != 1000u);
    assert(iss3 != iss2);
}

@("ISN: a different 4-tuple yields a different ISN")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);

    ubyte[1514] tx;
    immutable uint issA = handshakeIss(e.tbl, 52000, 1000, 500, tx[]);
    immutable uint issB = handshakeIss(e.tbl, 52001, 1000, 500, tx[]);
    assert(issA != issB);
}

@("ISN: same key, tuple, and epoch is deterministic; epoch rotates the value")
unittest
{
    FlowTuple t = FlowTuple.fromBytes(LOCAL_IP, 8080, PEER_IP, 53000);
    assert(computeKeyedIsn(t, 7, ISN_KEY) == computeKeyedIsn(t, 7, ISN_KEY));
    immutable uint a = computeKeyedIsn(t, 7, ISN_KEY);
    immutable uint b = computeKeyedIsn(t, 8, ISN_KEY);
    assert(a != b);
    // The low 5 bits carry the epoch so stale predictions expire.
    assert((a & 0x1Fu) == 7u);
    assert((b & 0x1Fu) == 8u);
    // A rotated key changes the value for the same tuple and epoch.
    static immutable ubyte[16] otherKey = [
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
        0x1D, 0x1E, 0x1F, 0x20
    ];
    assert(computeKeyedIsn(t, 7, otherKey) != a);
    // An address or port change changes the value.
    FlowTuple t2 = FlowTuple.fromBytes(LOCAL_IP, 8080, PEER_IP, 53001);
    assert(computeKeyedIsn(t2, 7, ISN_KEY) != a);
    // A different peer address changes the value.
    static immutable ubyte[4] altPeer = [10, 0, 2, 3];
    FlowTuple t3 = FlowTuple.fromBytes(LOCAL_IP, 8080, altPeer, 53000);
    assert(computeKeyedIsn(t3, 7, ISN_KEY) != a);
    // The v6 domain carries the epoch too and cannot alias v4 values
    // through the domain tag.
    static immutable ubyte[16] localIp6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
    ];
    static immutable ubyte[16] peerIp6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    ];
    FlowTuple t6 = FlowTuple.fromV6Bytes(localIp6, 8080, peerIp6, 53000);
    assert((computeKeyedIsn(t6, 7, ISN_KEY) & 0x1Fu) == 7u);
    static assert(SYN_COOKIE_EPOCH_MS == 64_000UL);
}

@("ISN: epoch rotation moves the SYN,ACK number on a reconnect")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);

    ubyte[1514] tx;
    ubyte[1515] rx;
    // First handshake at epoch 0 time, then tear the child down with
    // an edge RST so no TIME_WAIT blocks the same 4-tuple reconnect.
    immutable uint iss1 = handshakeIss(e.tbl, 54000, 1000, 100, tx[]);
    size_t n = makeTcpFrame(PEER_IP, 54000, LOCAL_IP, 8080, 1001, iss1 + 1, TCP_RST, 16384, rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 101, tx[]);

    // Same tuple, one epoch later: the value must change, and the
    // counter-path prediction iss1 + 1000 must miss.
    immutable uint iss2 = handshakeIss(e.tbl, 54000, 5000, 100 + SYN_COOKIE_EPOCH_MS, tx[]);
    assert(iss2 != iss1);
    assert(iss2 != iss1 + 1000u);
}

@("ISN: keyless tables keep the legacy counter so replay stays byte-exact")
unittest
{
    SecEnv e;
    assert(e.setup(false, false));
    assert(e.listenLocal() >= 0);

    ubyte[1514] tx;
    immutable uint iss1 = handshakeIss(e.tbl, 55000, 1000, 500, tx[]);
    immutable uint iss2 = handshakeIss(e.tbl, 55001, 2000, 500, tx[]);
    assert(cast(uint)(iss2 - iss1) == 1000u);

    // A policy with no installed key keeps the same fallback.
    SecEnv k;
    assert(k.setup(true, false));
    assert(k.listenLocal() >= 0);
    immutable uint iss3 = handshakeIss(k.tbl, 55000, 1000, 500, tx[]);
    immutable uint iss4 = handshakeIss(k.tbl, 55001, 2000, 500, tx[]);
    assert(cast(uint)(iss4 - iss3) == 1000u);
}

@("ISN: the SYN-cookie child rule keeps the cookie-derived ISN")
unittest
{
    // loadLevel >= 2 with synCookieEnabled hands the child an ISN of
    // ackNum - 1 (ticket 3d4afcaed1 keeps this rule untouched).
    SecEnv e;
    assert(e.setup(true, true));
    e.policy.synCookieEnabled = true;
    e.policy.setLoadLevel(3);
    assert(e.listenLocal() >= 0);

    ubyte[1514] tx;
    ubyte[1514] rx;
    // SYN: the stack answers a stateless cookie SYN,ACK.
    size_t n = makeTcpFrame(PEER_IP, 56000, LOCAL_IP, 8080, 1000, 0, TCP_SYN, 16384, rx[]);
    assert(n > 0);
    size_t txLen = e.tbl.ingest(rx[0 .. n], 500, tx[]);
    assert(txLen > 0);
    TcpHeader sa = parseTxTcp(tx[0 .. txLen]);
    assert(sa.isSyn() && sa.isAck());
    immutable uint cookie = sa.seqNum();

    // One data byte inside the cookie session: the child replies with
    // an ACK whose seq is cookie + 1. That pins the child ISN to the
    // cookie (ackNum - 1), not to any counter or keyed draw.
    static immutable ubyte[4] data = [1, 2, 3, 4];
    n = makeTcpDataFrame(PEER_IP, 56000, LOCAL_IP, 8080, 1001, cookie + 1,
            TCP_ACK | TCP_PSH, 16384, data[], rx[]);
    assert(n > 0);
    txLen = e.tbl.ingest(rx[0 .. n], 501, tx[]);
    assert(txLen > 0);
    TcpHeader ackSeg = parseTxTcp(tx[0 .. txLen]);
    assert(ackSeg.isAck());
    assert(ackSeg.seqNum() == cookie + 1);
    assert(ackSeg.ackNum() == 1005);
}

// ---------------------------------------------------------------------------
// Ticket 3610db37d5: RFC 5927 section 4.1 PMTU quote validation
// ---------------------------------------------------------------------------

/// Builds one Ethernet/IPv4/ICMP error frame quoting an inner L4
/// header. The quote carries the given 4-tuple; a TCP quote also
/// carries the given sequence number in the first TCP prefix byte
/// pair after the ports.
private size_t makeFragNeededFrame(const ref ubyte[4] routerIp, ushort mtu,
        ubyte quoteProto, const ref ubyte[4] qSrcIp, ushort qSrcPort,
        const ref ubyte[4] qDstIp, ushort qDstPort, uint qSeq, ubyte[] frame)
{
    immutable size_t icmpLen = 8 + IPV4_HLEN_MIN + 8; // header + 28-byte quote
    immutable size_t totalLen = IPV4_HLEN_MIN + icmpLen;
    immutable size_t frameLen = ETH_HLEN + totalLen;
    if (frame.length < frameLen)
        return 0;
    frame[0 .. frameLen] = 0;

    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IP);
    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.totalLength(cast(ushort) totalLen);
    ip.ttl = 64;
    ip.protocol = IPPROTO_ICMP;
    ip.srcAddr = routerIp;
    ip.dstAddr = LOCAL_IP;
    auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV4_HLEN_MIN]);
    assert(writeEthHeader(fs, eth) && writeIpv4Header(fs, ip));

    immutable size_t io = ETH_HLEN + IPV4_HLEN_MIN;
    frame[io] = ICMP_DEST_UNREACH;
    frame[io + 1] = ICMP_CODE_FRAG_NEEDED;
    writeU16BE(frame[io + 6 .. io + 8], mtu); // RFC 1191 next-hop MTU field
    // Quoted inner header: 20-byte IPv4 then ports then sequence.
    immutable size_t qo = io + 8;
    frame[qo] = 0x45;
    writeU16BE(frame[qo + 2 .. qo + 4], 28);
    frame[qo + 8] = 64;
    frame[qo + 9] = quoteProto;
    frame[qo + 12 .. qo + 16] = qSrcIp[];
    frame[qo + 16 .. qo + 20] = qDstIp[];
    writeU16BE(frame[qo + 20 .. qo + 22], qSrcPort);
    writeU16BE(frame[qo + 22 .. qo + 24], qDstPort);
    writeU32BE(frame[qo + 24 .. qo + 28], qSeq);
    writeU16BE(frame[io + 2 .. io + 4], internetChecksum(frame[io .. io + icmpLen]));
    writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12], internetChecksum(frame[ETH_HLEN .. io]));
    return frameLen;
}

/// Builds one Ethernet/IPv6/ICMPv6 Packet Too Big frame quoting an
/// inner L4 header with the given 4-tuple and sequence bytes.
private size_t makePtbFrame(uint mtu, ubyte quoteProto, const ref ubyte[16] qSrcIp,
        ushort qSrcPort, const ref ubyte[16] qDstIp, ushort qDstPort, uint qSeq, ubyte[] frame)
{
    immutable size_t icmpLen = 8 + IPV6_HLEN + 8; // header + 48-byte quote
    immutable size_t frameLen = ETH_HLEN + IPV6_HLEN + icmpLen;
    if (frame.length < frameLen)
        return 0;
    frame[0 .. frameLen] = 0;

    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IPV6);
    Ipv6Header ip6;
    ip6.setVerTcFlow(6, 0, 0);
    ip6.payloadLength = cast(ushort) icmpLen;
    ip6.nextHeader = IPPROTO_ICMPV6;
    ip6.hopLimit = 64;
    ip6.srcAddr = PEER_IP6;
    ip6.dstAddr = LOCAL_IP6;
    auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV6_HLEN]);
    assert(writeEthHeader(fs, eth) && writeIpv6Header(fs, ip6));

    immutable size_t io = ETH_HLEN + IPV6_HLEN;
    frame[io] = ICMPV6_PACKET_TOO_BIG;
    writeU32BE(frame[io + 4 .. io + 8], mtu); // RFC 4443 §3.2 MTU field
    // Quoted inner header: 40-byte IPv6 then ports then sequence.
    immutable size_t qo = io + 8;
    frame[qo] = 0x60;
    writeU16BE(frame[qo + 4 .. qo + 6], 8);
    frame[qo + 6] = quoteProto;
    frame[qo + 7] = 64;
    frame[qo + 8 .. qo + 24] = qSrcIp[];
    frame[qo + 24 .. qo + 40] = qDstIp[];
    writeU16BE(frame[qo + 40 .. qo + 42], qSrcPort);
    writeU16BE(frame[qo + 42 .. qo + 44], qDstPort);
    writeU32BE(frame[qo + 44 .. qo + 48], qSeq);
    writeU16BE(frame[io + 2 .. io + 4], icmpv6Checksum(PEER_IP6, LOCAL_IP6,
            frame[io .. io + icmpLen]));
    return frameLen;
}

/// Parses the TCP header of a stack-emitted Ethernet/IPv6 frame.
private TcpHeader parseTxTcp6(const(ubyte)[] frame)
{
    assert(frame.length >= ETH_HLEN + IPV6_HLEN + TCP_HLEN_MIN);
    PacketSlice ps = PacketSlice(frame[ETH_HLEN + IPV6_HLEN .. $]);
    TcpHeader th;
    assert(parseTcpHeader(ps, th));
    return th;
}

/// Builds one Ethernet/IPv6/TCP frame with a correct TCP checksum.
private size_t makeTcp6Frame(ushort srcPort, ushort dstPort, uint seq, uint ack,
        ubyte flags, ushort window, ubyte[] frame)
{
    immutable size_t frameLen = ETH_HLEN + IPV6_HLEN + TCP_HLEN_MIN;
    if (frame.length < frameLen)
        return 0;
    frame[0 .. frameLen] = 0;

    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IPV6);
    Ipv6Header ip6;
    ip6.setVerTcFlow(6, 0, 0);
    ip6.payloadLength = TCP_HLEN_MIN;
    ip6.nextHeader = IPPROTO_TCP;
    ip6.hopLimit = 64;
    ip6.srcAddr = PEER_IP6;
    ip6.dstAddr = LOCAL_IP6;
    TcpHeader th;
    th.srcPort(srcPort);
    th.dstPort(dstPort);
    th.seqNum(seq);
    th.ackNum(ack);
    th.setDataOffset(5);
    th.flags = flags;
    th.window(window);
    th.checksum(0);
    auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV6_HLEN + TCP_HLEN_MIN]);
    assert(writeEthHeader(fs, eth) && writeIpv6Header(fs, ip6));
    immutable size_t off = ETH_HLEN + IPV6_HLEN;
    auto ts = MutPacketSlice(frame[off .. off + TCP_HLEN_MIN]);
    assert(writeTcpHeader(ts, th));
    writeU16BE(frame[off + 16 .. off + 18], ipv6TransportChecksum(PEER_IP6,
            LOCAL_IP6, IPPROTO_TCP, frame[off .. off + TCP_HLEN_MIN]));
    return frameLen;
}

/// Drives a passive v6 handshake to one listener on port 443 and
/// reports the child ISN carried by the SYN,ACK reply.
private uint handshakeIss6(ref SocketTable tbl, ushort peerPort, uint peerSeq,
        ulong nowMs, ubyte[] tx)
{
    ubyte[1514] rx;
    size_t n = makeTcp6Frame(peerPort, 443, peerSeq, 0, TCP_SYN, 16384, rx[]);
    assert(n > 0);
    size_t txLen = tbl.ingest(rx[0 .. n], nowMs, tx);
    assert(txLen > 0);
    TcpHeader sa = parseTxTcp6(tx[0 .. txLen]);
    assert(sa.isSyn() && sa.isAck());
    immutable uint iss = sa.seqNum();
    n = makeTcp6Frame(peerPort, 443, peerSeq + 1, iss + 1, TCP_ACK, 16384, rx[]);
    assert(n > 0);
    assert(tbl.ingest(rx[0 .. n], nowMs + 1, tx) == 0);
    return iss;
}

/// Dual-stack fixture: v4 and v6 stacks with one linked socket table.
/// Both stacks therefore carry the socket table quote verifier.
private struct SecEnv6
{
@safe @nogc nothrow:
    Ipv4Stack stack4;
    Ipv6Stack stack6;
    UdpEndpoint udp;
    TcpEndpoint tcp;
    SocketTable tbl;
    int listenFd6 = -1;

    bool setup()
    {
        Ipv4Config c4;
        c4.localIp = LOCAL_IP;
        c4.netmask = [255, 255, 255, 0];
        c4.localMac = LOCAL_MAC;
        if (!stack4.init(c4))
            return false;
        Ipv6Config c6;
        c6.localIp = LOCAL_IP6;
        c6.localMac = LOCAL_MAC;
        if (!stack6.init(c6))
            return false;
        stack6.ndp.insertStatic(PEER_IP6, PEER_MAC, 1);
        if (!tbl.link(&stack4, &udp, &tcp))
            return false;
        return tbl.linkV6(&stack6);
    }

    /// One v6 LISTEN socket on port 443 bound to the wildcard address.
    int listenLocal6()
    {
        ubyte[16] anyIp6;
        int srv = tbl.socketV6(SocketType.stream);
        assert(srv >= 0);
        assert(tbl.bindV6(srv, anyIp6, 443) == SocketError.ok);
        assert(tbl.listen(srv, 4) == SocketError.ok);
        listenFd6 = srv;
        return srv;
    }
}

@("PMTU: a forged Frag Needed or PTB quote leaves PMTU unchanged")
unittest
{
    // v4: quote our address with a 4-tuple that names no connection.
    SecEnv e;
    assert(e.setup(true, true));
    ubyte[1514] rx;
    ubyte[1514] tx;
    size_t n = makeFragNeededFrame(PEER_IP, 1400, IPPROTO_TCP, LOCAL_IP, 41000,
            PEER_IP, 9999, 777, rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 500, tx[]);
    assert(e.stack.pmtu.getMtu(PEER_IP, 1500, 500) == 1500);

    // A UDP quote names no TCP connection and carries no proof.
    n = makeFragNeededFrame(PEER_IP, 1400, IPPROTO_UDP, LOCAL_IP, 41001, PEER_IP, 9999, 777, rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 501, tx[]);
    assert(e.stack.pmtu.getMtu(PEER_IP, 1500, 501) == 1500);

    // v6: the same shape through Packet Too Big.
    SecEnv6 e6;
    assert(e6.setup());
    n = makePtbFrame(1400, IPPROTO_TCP, LOCAL_IP6, 41002, PEER_IP6, 9999, 777, rx[]);
    assert(n > 0);
    e6.tbl.ingest(rx[0 .. n], 500, tx[]);
    assert(e6.stack6.pmtu.getMtu(PEER_IP6, 1500, 500) == 1500);
}

@("PMTU: a quote on a live connection but out-of-window seq leaves PMTU unchanged")
unittest
{
    // v4: complete a handshake, then close the child. The FIN sits in
    // flight, so the connection is live with one sequence in the window.
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);
    ubyte[1514] rx;
    ubyte[1514] tx;
    immutable uint iss = handshakeIss(e.tbl, 47000, 1000, 500, tx[]);
    int cfd;
    ubyte[4] peerOut;
    ushort peerPort;
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.ok);
    size_t finLen;
    assert(e.tbl.close(cfd, 501, tx[], finLen) == SocketError.ok);
    assert(finLen > 0);

    // The 4-tuple matches but the sequence is far outside the window.
    size_t n = makeFragNeededFrame(PEER_IP, 1400, IPPROTO_TCP, LOCAL_IP, 8080,
            PEER_IP, peerPort, iss + 5000, rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 502, tx[]);
    assert(e.stack.pmtu.getMtu(PEER_IP, 1500, 502) == 1500);

    // v6: same shape through Packet Too Big on a closed v6 child.
    SecEnv6 e6;
    assert(e6.setup());
    assert(e6.listenLocal6() >= 0);
    immutable uint iss6 = handshakeIss6(e6.tbl, 47100, 1000, 500, tx[]);
    int cfd6;
    ubyte[16] peerOut6;
    assert(e6.tbl.acceptV6(e6.listenFd6, cfd6, peerOut6, peerPort) == SocketError.ok);
    assert(e6.tbl.close(cfd6, 501, tx[], finLen) == SocketError.ok);
    assert(finLen > 0);
    n = makePtbFrame(1400, IPPROTO_TCP, LOCAL_IP6, 443, PEER_IP6, peerPort, iss6 + 5000, rx[]);
    assert(n > 0);
    e6.tbl.ingest(rx[0 .. n], 502, tx[]);
    assert(e6.stack6.pmtu.getMtu(PEER_IP6, 1500, 502) == 1500);
}

@("PMTU: an in-window quote tied to a live connection lowers PMTU")
unittest
{
    // v4: the quoted sequence is the one the FIN carries.
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);
    ubyte[1514] rx;
    ubyte[1514] tx;
    immutable uint iss = handshakeIss(e.tbl, 47200, 1000, 500, tx[]);
    int cfd;
    ubyte[4] peerOut;
    ushort peerPort;
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.ok);
    uint issA, unaA, nxtA, rcvA;
    assert(e.tbl.seqOf(cfd, issA, unaA, nxtA, rcvA)); // before close
    assert(issA == iss && unaA == iss + 1 && nxtA == iss + 1);
    size_t finLen;
    assert(e.tbl.close(cfd, 501, tx[], finLen) == SocketError.ok);
    assert(finLen > 0); // the FIN carries iss + 1: the window is now [iss+1, iss+2)

    size_t n = makeFragNeededFrame(PEER_IP, 1400, IPPROTO_TCP, LOCAL_IP, 8080,
            PEER_IP, peerPort, iss + 1, rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 502, tx[]);
    assert(e.stack.pmtu.getMtu(PEER_IP, 1500, 502) == 1400);

    // v6: the in-window PTB lowers the v6 PMTU.
    SecEnv6 e6;
    assert(e6.setup());
    assert(e6.listenLocal6() >= 0);
    immutable uint iss6 = handshakeIss6(e6.tbl, 47300, 1000, 500, tx[]);
    int cfd6;
    ubyte[16] peerOut6;
    assert(e6.tbl.acceptV6(e6.listenFd6, cfd6, peerOut6, peerPort) == SocketError.ok);
    assert(e6.tbl.close(cfd6, 501, tx[], finLen) == SocketError.ok);
    assert(finLen > 0);
    n = makePtbFrame(1400, IPPROTO_TCP, LOCAL_IP6, 443, PEER_IP6, peerPort, iss6 + 1, rx[]);
    assert(n > 0);
    e6.tbl.ingest(rx[0 .. n], 502, tx[]);
    assert(e6.stack6.pmtu.getMtu(PEER_IP6, 1500, 502) == 1400);
}

@("PMTU: a quoted MTU above the interface MTU never raises PMTU")
unittest
{
    // v4: first lower with a valid in-window quote, then quote 9000.
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);
    ubyte[1514] rx;
    ubyte[1514] tx;
    immutable uint iss = handshakeIss(e.tbl, 47400, 1000, 500, tx[]);
    int cfd;
    ubyte[4] peerOut;
    ushort peerPort;
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.ok);
    size_t finLen;
    assert(e.tbl.close(cfd, 501, tx[], finLen) == SocketError.ok);
    assert(finLen > 0); // the FIN carries iss + 1, in flight
    immutable uint liveSeq = iss + 1;

    size_t n = makeFragNeededFrame(PEER_IP, 1400, IPPROTO_TCP, LOCAL_IP, 8080,
            PEER_IP, peerPort, liveSeq, rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 502, tx[]);
    assert(e.stack.pmtu.getMtu(PEER_IP, 1500, 502) == 1400);

    // The huge quote passes the RFC 5927 check but the cache clamps it:
    // the entry must never rise back above the stored or interface value.
    n = makeFragNeededFrame(PEER_IP, 9000, IPPROTO_TCP, LOCAL_IP, 8080,
            PEER_IP, peerPort, liveSeq, rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 503, tx[]);
    assert(e.stack.pmtu.getMtu(PEER_IP, 1500, 503) == 1400);
    // A floor quote still clamps to the RFC 791 minimum.
    n = makeFragNeededFrame(PEER_IP, 40, IPPROTO_TCP, LOCAL_IP, 8080, PEER_IP,
            peerPort, liveSeq, rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 504, tx[]);
    assert(e.stack.pmtu.getMtu(PEER_IP, 1500, 504) == IPV4_MIN_MTU);

    // v6: a fresh table clamps a 9000-byte PTB to the interface MTU.
    SecEnv6 e6;
    assert(e6.setup());
    assert(e6.listenLocal6() >= 0);
    immutable uint iss6 = handshakeIss6(e6.tbl, 47500, 1000, 500, tx[]);
    int cfd6;
    ubyte[16] peerOut6;
    assert(e6.tbl.acceptV6(e6.listenFd6, cfd6, peerOut6, peerPort) == SocketError.ok);
    assert(e6.tbl.close(cfd6, 501, tx[], finLen) == SocketError.ok);
    assert(finLen > 0);
    n = makePtbFrame(9000, IPPROTO_TCP, LOCAL_IP6, 443, PEER_IP6, peerPort, iss6 + 1, rx[]);
    assert(n > 0);
    e6.tbl.ingest(rx[0 .. n], 502, tx[]);
    assert(e6.stack6.pmtu.getMtu(PEER_IP6, 1500, 502) == 1500);
}

// ---------------------------------------------------------------------------
// Ticket f8518e704f: RFC 6864 section 4 zero TX Identification
// ---------------------------------------------------------------------------

/// Builds one Ethernet/IPv4/ICMP Echo Request frame with a correct
/// ICMP checksum. The inbound ID is deliberately nonzero: only TX
/// frames are pinned to zero.
private size_t makeEchoFrame(const ref ubyte[4] srcIp, ubyte[] frame)
{
    immutable size_t icmpLen = 16; // header + 8 payload bytes
    immutable size_t totalLen = IPV4_HLEN_MIN + icmpLen;
    immutable size_t frameLen = ETH_HLEN + totalLen;
    if (frame.length < frameLen)
        return 0;
    frame[0 .. frameLen] = 0;

    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IP);
    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.totalLength(cast(ushort) totalLen);
    ip.identification(cast(ushort) 0xABCD);
    ip.ttl = 64;
    ip.protocol = IPPROTO_ICMP;
    ip.srcAddr = srcIp;
    ip.dstAddr = LOCAL_IP;
    auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV4_HLEN_MIN]);
    assert(writeEthHeader(fs, eth) && writeIpv4Header(fs, ip));

    immutable size_t io = ETH_HLEN + IPV4_HLEN_MIN;
    frame[io] = ICMP_ECHO_REQUEST;
    writeU16BE(frame[io + 4 .. io + 6], 0x1234); // echo id
    writeU16BE(frame[io + 6 .. io + 8], 1); // echo seq
    static immutable ubyte[8] echoPayload = [1, 2, 3, 4, 5, 6, 7, 8];
    frame[io + 8 .. io + 16] = echoPayload[];
    writeU16BE(frame[io + 2 .. io + 4], internetChecksum(frame[io .. io + icmpLen]));
    writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12], internetChecksum(frame[ETH_HLEN .. io]));
    return frameLen;
}

@("IP-ID: TX TCP frames carry Identification 0, not a counter")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);
    ubyte[1514] rx;
    ubyte[1514] tx;

    // SYN,ACK of a passive handshake.
    handshakeIss(e.tbl, 58000, 1000, 500, tx[]);
    assert(parseTxIpv4(tx[0 .. ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN]).identification() == 0);

    // A data segment on the accepted child.
    int cfd;
    ubyte[4] peerOut;
    ushort peerPort;
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.ok);
    static immutable ubyte[4] data = [0xDE, 0xAD, 0xBE, 0xEF];
    size_t written;
    size_t txLen;
    assert(e.tbl.send(cfd, data[], 502, tx[], written, txLen) == SocketError.ok);
    assert(written == 4 && txLen > 0);
    Ipv4Header txIp = parseTxIpv4(tx[0 .. txLen]);
    assert(txIp.identification() == 0);
    assert(txIp.dontFragment()); // atomic datagram: RFC 6864 allows zero

    // The FIN of the close is zero too, so no frame in the sample steps.
    size_t finLen;
    assert(e.tbl.close(cfd, 503, tx[], finLen) == SocketError.ok);
    assert(finLen > 0);
    assert(parseTxIpv4(tx[0 .. finLen]).identification() == 0);
}

@("IP-ID: the ICMP Echo Reply carries Identification 0")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    ubyte[1514] rx;
    ubyte[1514] tx;
    size_t n = makeEchoFrame(PEER_IP, rx[]);
    assert(n > 0);
    auto res = e.stack.receiveFrame(rx[0 .. n], 500, tx[]);
    assert(res.txLen > 0);
    Ipv4Header reply = parseTxIpv4(tx[0 .. res.txLen]);
    assert(reply.identification() == 0);
    assert(reply.dontFragment());
    assert(tx[ETH_HLEN + IPV4_HLEN_MIN] == ICMP_ECHO_REPLY);
}

// ---------------------------------------------------------------------------
// Ticket 3294993c24: ICMP and ICMPv6 echo reply budgets
// ---------------------------------------------------------------------------

/// One window holds this many echo replies in each stack.
private enum ECHO_BUDGET = 100;

/// Builds one Ethernet/IPv6/ICMPv6 Echo Request frame with a correct
/// checksum. The body carries a 4-byte payload after the 8-byte header.
private size_t makeEchoFrame6(ubyte[] frame)
{
    immutable size_t icmpLen = 12;
    immutable size_t frameLen = ETH_HLEN + IPV6_HLEN + icmpLen;
    if (frame.length < frameLen)
        return 0;
    frame[0 .. frameLen] = 0;

    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType = ETH_P_IPV6;
    Ipv6Header ip;
    ip.setVerTcFlow(6, 0, 0);
    ip.payloadLength = cast(ushort) icmpLen;
    ip.nextHeader = IPPROTO_ICMPV6;
    ip.hopLimit = 64;
    ip.srcAddr = PEER_IP6;
    ip.dstAddr = LOCAL_IP6;
    auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV6_HLEN]);
    assert(writeEthHeader(fs, eth) && writeIpv6Header(fs, ip));

    immutable size_t io = ETH_HLEN + IPV6_HLEN;
    frame[io] = ICMPV6_ECHO_REQUEST;
    writeU16BE(frame[io + 4 .. io + 6], 0x4A17); // echo id
    writeU16BE(frame[io + 6 .. io + 8], 1); // echo seq
    static immutable ubyte[4] echoPayload6 = [10, 11, 12, 13];
    frame[io + 8 .. io + 12] = echoPayload6[];
    writeU16BE(frame[io + 2 .. io + 4], icmpv6Checksum(PEER_IP6, LOCAL_IP6,
            frame[io .. io + icmpLen]));
    return frameLen;
}

/// One bare IPv6 stack with the FD00::2 test address.
private Ipv6Stack makeStack6()
{
    Ipv6Config cfg;
    cfg.localIp = LOCAL_IP6;
    cfg.localMac = LOCAL_MAC;
    Ipv6Stack st;
    assert(st.init(cfg));
    return st;
}

@("Echo: a flood of budget+10 ICMPv4 requests gets at most 100 replies")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    ubyte[1514] rx;
    ubyte[1514] tx;
    size_t n = makeEchoFrame(PEER_IP, rx[]);
    assert(n > 0);

    // 110 requests inside one 1-second window. The stack answers the
    // first 100 and drops the last 10 in silence.
    size_t replies;
    foreach (i; 0 .. ECHO_BUDGET + 10)
    {
        auto res = e.stack.receiveFrame(rx[0 .. n], 1000 + i, tx[]);
        if (res.txLen > 0)
        {
            assert(res.event == Ipv4RxEvent.icmpReplyTx);
            assert(tx[ETH_HLEN + IPV4_HLEN_MIN] == ICMP_ECHO_REPLY);
            replies++;
        }
    }
    assert(replies == ECHO_BUDGET);

    // The next window opens the budget again.
    auto res = e.stack.receiveFrame(rx[0 .. n], 2000, tx[]);
    assert(res.event == Ipv4RxEvent.icmpReplyTx && res.txLen > 0);
}

@("Echo: a modest ICMPv4 echo rate answers every request")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    ubyte[1514] rx;
    ubyte[1514] tx;
    size_t n = makeEchoFrame(PEER_IP, rx[]);
    assert(n > 0);

    // 60 requests spread over three seconds: 20 per window, well
    // under budget, so every request gets its Echo Reply.
    size_t replies;
    foreach (i; 0 .. 60)
    {
        auto res = e.stack.receiveFrame(rx[0 .. n], 1000 + i * 50, tx[]);
        if (res.txLen > 0)
        {
            assert(res.event == Ipv4RxEvent.icmpReplyTx);
            assert(tx[ETH_HLEN + IPV4_HLEN_MIN] == ICMP_ECHO_REPLY);
            replies++;
        }
    }
    assert(replies == 60);
}

@("Echo: a flood of budget+10 ICMPv6 requests gets at most 100 replies")
unittest
{
    auto st = makeStack6();
    ubyte[1514] rx;
    ubyte[1514] tx;
    size_t n = makeEchoFrame6(rx[]);
    assert(n > 0);

    // Same shape as the ICMPv4 pin, through Ipv6Stack.receiveFrame.
    size_t replies;
    foreach (i; 0 .. ECHO_BUDGET + 10)
    {
        auto res = st.receiveFrame(rx[0 .. n], 1000 + i, tx[]);
        if (res.txLen > 0)
        {
            assert(res.event == Ipv6RxEvent.icmpv6ReplyTx);
            assert(tx[ETH_HLEN + IPV6_HLEN] == ICMPV6_ECHO_REPLY);
            replies++;
        }
    }
    assert(replies == ECHO_BUDGET);

    // The next window opens the budget again.
    auto res = st.receiveFrame(rx[0 .. n], 2000, tx[]);
    assert(res.event == Ipv6RxEvent.icmpv6ReplyTx && res.txLen > 0);
}

@("Echo: a modest ICMPv6 echo rate answers every request")
unittest
{
    auto st = makeStack6();
    ubyte[1514] rx;
    ubyte[1514] tx;
    size_t n = makeEchoFrame6(rx[]);
    assert(n > 0);

    // 60 requests spread over three seconds, all answered.
    size_t replies;
    foreach (i; 0 .. 60)
    {
        auto res = st.receiveFrame(rx[0 .. n], 1000 + i * 50, tx[]);
        if (res.txLen > 0)
        {
            assert(res.event == Ipv6RxEvent.icmpv6ReplyTx);
            assert(tx[ETH_HLEN + IPV6_HLEN] == ICMPV6_ECHO_REPLY);
            replies++;
        }
    }
    assert(replies == 60);
}

// ---------------------------------------------------------------------------
// Ticket b95ce8f8d8: RFC 5961 per-connection challenge-ACK budget
// ---------------------------------------------------------------------------

/// One challenge ACK per connection per window. Both challenge-ACK
/// sites share this window.
private enum CHALLENGE_ACK_WINDOW_MS = 1000UL;

/// Off-edge in-window RST toward an established connection. The
/// sequence sits 50 octets past the next receive octet, so RFC 5961
/// section 3.2 answers with a challenge ACK, not a reset.
private size_t makeOffEdgeRst(ushort peerPort, uint peerSeq, uint iss, ubyte[] frame)
{
    return makeTcpFrame(PEER_IP, peerPort, LOCAL_IP, 8080, peerSeq + 1 + 50,
            iss + 1, TCP_RST | TCP_ACK, 16384, frame);
}

@("Challenge ACK: an off-edge RST flood on one connection answers once per window")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);

    ubyte[1514] rx;
    ubyte[1514] tx;
    immutable uint iss = handshakeIss(e.tbl, 60000, 5000, 1000, tx[]);

    // First probe draws the challenge ACK. The reply shape is a pure
    // ACK naming the next receive octet.
    size_t n = makeOffEdgeRst(60000, 5000, iss, rx[]);
    assert(n > 0);
    size_t rn = e.tbl.ingest(rx[0 .. n], 1002, tx[]);
    assert(rn > 0);
    TcpHeader ca = parseTxTcp(tx[0 .. rn]);
    assert(ca.flags == TCP_ACK);
    assert(ca.ackNum() == 5001);

    // Same window, seven more probes: all silent.
    foreach (i; 0 .. 7)
    {
        n = makeOffEdgeRst(60000, 5000, iss, rx[]);
        assert(n > 0);
        assert(e.tbl.ingest(rx[0 .. n], 1003 + i, tx[]) == 0);
    }

    // The next window answers again. The budget is a rate limit, not
    // a shutdown.
    n = makeOffEdgeRst(60000, 5000, iss, rx[]);
    assert(n > 0);
    rn = e.tbl.ingest(rx[0 .. n], 1002 + CHALLENGE_ACK_WINDOW_MS, tx[]);
    assert(rn > 0);
    ca = parseTxTcp(tx[0 .. rn]);
    assert(ca.flags == TCP_ACK && ca.ackNum() == 5001);

    // The connection recovers: two in-order segments pass the
    // delayed-ACK rule, and the second carries the cumulative ACK.
    static immutable ubyte[1] oneByte = [65];
    n = makeTcpDataFrame(PEER_IP, 60000, LOCAL_IP, 8080, 5001, iss + 1,
            TCP_ACK | TCP_PSH, 16384, oneByte[], rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 2003, tx[]);
    n = makeTcpDataFrame(PEER_IP, 60000, LOCAL_IP, 8080, 5002, iss + 1,
            TCP_ACK | TCP_PSH, 16384, oneByte[], rx[]);
    assert(n > 0);
    rn = e.tbl.ingest(rx[0 .. n], 2004, tx[]);
    assert(rn > 0);
    assert(parseTxTcp(tx[0 .. rn]).ackNum() == 5003);

    // An edge RST still resets. The budget never gates the reset path.
    n = makeTcpFrame(PEER_IP, 60000, LOCAL_IP, 8080, 5003, iss + 1, TCP_RST | TCP_ACK, 16384, rx[]);
    assert(n > 0);
    assert(e.tbl.ingest(rx[0 .. n], 2005, tx[]) == 0);
}

@("Challenge ACK: a flooded connection cannot spend a second connection's budget")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);

    ubyte[1514] rx;
    ubyte[1514] tx;
    // Two children on one listener: ports 61000 and 61001.
    immutable uint issA = handshakeIss(e.tbl, 61000, 7000, 500, tx[]);
    immutable uint issB = handshakeIss(e.tbl, 61001, 8000, 500, tx[]);

    // Connection A burns its window: one answer, then silence.
    size_t n = makeOffEdgeRst(61000, 7000, issA, rx[]);
    assert(n > 0);
    assert(e.tbl.ingest(rx[0 .. n], 1000, tx[]) > 0);
    foreach (i; 0 .. 4)
    {
        n = makeOffEdgeRst(61000, 7000, issA, rx[]);
        assert(n > 0);
        assert(e.tbl.ingest(rx[0 .. n], 1001 + i, tx[]) == 0);
    }

    // Same window, connection B answers its own first probe. A shared
    // host counter would go silent here: the CVE-2016-5696 shape.
    n = makeOffEdgeRst(61001, 8000, issB, rx[]);
    assert(n > 0);
    size_t rn = e.tbl.ingest(rx[0 .. n], 1002, tx[]);
    assert(rn > 0);
    TcpHeader ca = parseTxTcp(tx[0 .. rn]);
    assert(ca.flags == TCP_ACK && ca.ackNum() == 8001);
}

@("Challenge ACK: in-window data ACKs keep their rate under throttle")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);

    ubyte[1514] rx;
    ubyte[1514] tx;
    immutable uint iss = handshakeIss(e.tbl, 62000, 6000, 300, tx[]);

    // Burn the challenge budget: one answer, three probes throttled.
    size_t n = makeOffEdgeRst(62000, 6000, iss, rx[]);
    assert(n > 0);
    assert(e.tbl.ingest(rx[0 .. n], 1000, tx[]) > 0);
    foreach (i; 0 .. 3)
    {
        n = makeOffEdgeRst(62000, 6000, iss, rx[]);
        assert(n > 0);
        assert(e.tbl.ingest(rx[0 .. n], 1001 + i, tx[]) == 0);
    }

    // Four in-order octets while the connection is throttled. The
    // delayed-ACK rule answers every second segment, and the throttle
    // never touches it: two ACK frames, the last covering all four
    // octets.
    static immutable ubyte[1] oneByte = [66];
    size_t acks;
    uint ackSeen;
    foreach (i; 0 .. 4)
    {
        n = makeTcpDataFrame(PEER_IP, 62000, LOCAL_IP, 8080, 6001 + i, iss + 1,
                TCP_ACK | TCP_PSH, 16384, oneByte[], rx[]);
        assert(n > 0);
        size_t rn = e.tbl.ingest(rx[0 .. n], 1010 + i, tx[]);
        if (rn > 0)
        {
            TcpHeader da = parseTxTcp(tx[0 .. rn]);
            assert(da.flags == TCP_ACK);
            acks += 1;
            ackSeen = da.ackNum();
        }
    }
    assert(acks == 2);
    assert(ackSeen == 6005);
}

// ---------------------------------------------------------------------------
// Ticket d9a3da2cd1: wire-pattern pins from the 2026-12 evaluation
// (wiki Security-Vuln-Eval-2026-12). Items covered here: ICMP and
// ICMPv6 Redirect (3, 10), ghost ACK range (4), deep extension-header
// chains (5), IPv4 options (6), SYN-cookie replay bounds (7), fragment
// policy (9), forged-ICMP-never-reaches-a-socket, URG receive policy,
// and the adversarial SACK shape (16). Items 1, 2, 13, 14, and 15 are
// pinned by the sections above. The scapy suites add the wire halves.
// ---------------------------------------------------------------------------

enum ubyte ICMP_REDIRECT = 5; // RFC 792: host redirect
enum ubyte ICMPV6_REDIRECT = 137; // RFC 4861 4.2

/// Builds one Ethernet/IPv4/TCP frame with IPv4 header options, TCP
/// options, payload, and an urgent pointer. Only used fields are set.
private size_t makeTcpOptFrame(const ref ubyte[4] srcIp, ushort srcPort,
        const ref ubyte[4] dstIp, ushort dstPort, uint seq, uint ack, ubyte flags,
        ushort window, const(ubyte)[] payload, const(ubyte)[] ipOptions,
        const(ubyte)[] tcpOptions, ushort urp, ubyte[] frame)
{
    immutable size_t ihlBytes = IPV4_HLEN_MIN + ipOptions.length;
    immutable size_t tcpLen = TCP_HLEN_MIN + tcpOptions.length + payload.length;
    immutable size_t frameLen = ETH_HLEN + ihlBytes + tcpLen;
    if (frame.length < frameLen)
        return 0;
    frame[0 .. frameLen] = 0;

    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IP);
    Ipv4Header ip;
    ip.setVersionIhl(4, cast(ubyte)(ihlBytes / 4));
    ip.totalLength(cast(ushort)(ihlBytes + tcpLen));
    ip.ttl = 64;
    ip.protocol = IPPROTO_TCP;
    ip.srcAddr = srcIp;
    ip.dstAddr = dstIp;
    auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV4_HLEN_MIN]);
    assert(writeEthHeader(fs, eth) && writeIpv4Header(fs, ip));
    frame[ETH_HLEN + IPV4_HLEN_MIN .. ETH_HLEN + ihlBytes] = ipOptions[];

    immutable size_t off = ETH_HLEN + ihlBytes;
    TcpHeader th;
    th.srcPort(srcPort);
    th.dstPort(dstPort);
    th.seqNum(seq);
    th.ackNum(ack);
    th.setDataOffset(cast(ubyte)((TCP_HLEN_MIN + tcpOptions.length) / 4));
    th.flags = flags;
    th.window(window);
    th.urgentPtr(urp);
    th.checksum(0);
    auto ts = MutPacketSlice(frame[off .. off + TCP_HLEN_MIN]);
    assert(writeTcpHeader(ts, th));
    frame[off + TCP_HLEN_MIN .. off + TCP_HLEN_MIN + tcpOptions.length] = tcpOptions[];
    frame[off + TCP_HLEN_MIN + tcpOptions.length .. off + tcpLen] = payload[];
    writeU16BE(frame[off + 16 .. off + 18], tcpChecksum(srcIp, dstIp, frame[off .. off + tcpLen]));
    writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12],
            internetChecksum(frame[ETH_HLEN .. ETH_HLEN + ihlBytes]));
    return frameLen;
}

/// Builds one Ethernet/IPv6/TCP data frame with a correct checksum.
private size_t makeTcp6DataFrame(ushort srcPort, ushort dstPort, uint seq,
        uint ack, ubyte flags, ushort window, const(ubyte)[] payload, ubyte[] frame)
{
    immutable size_t tcpLen = TCP_HLEN_MIN + payload.length;
    immutable size_t frameLen = ETH_HLEN + IPV6_HLEN + tcpLen;
    if (frame.length < frameLen)
        return 0;
    frame[0 .. frameLen] = 0;

    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IPV6);
    Ipv6Header ip6;
    ip6.setVerTcFlow(6, 0, 0);
    ip6.payloadLength = cast(ushort) tcpLen;
    ip6.nextHeader = IPPROTO_TCP;
    ip6.hopLimit = 64;
    ip6.srcAddr = PEER_IP6;
    ip6.dstAddr = LOCAL_IP6;
    TcpHeader th;
    th.srcPort(srcPort);
    th.dstPort(dstPort);
    th.seqNum(seq);
    th.ackNum(ack);
    th.setDataOffset(5);
    th.flags = flags;
    th.window(window);
    th.checksum(0);
    auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV6_HLEN + TCP_HLEN_MIN]);
    assert(writeEthHeader(fs, eth) && writeIpv6Header(fs, ip6));
    immutable size_t off = ETH_HLEN + IPV6_HLEN;
    auto ts = MutPacketSlice(frame[off .. off + TCP_HLEN_MIN]);
    assert(writeTcpHeader(ts, th));
    frame[off + TCP_HLEN_MIN .. off + tcpLen] = payload[];
    writeU16BE(frame[off + 16 .. off + 18], ipv6TransportChecksum(PEER_IP6,
            LOCAL_IP6, IPPROTO_TCP, frame[off .. off + tcpLen]));
    return frameLen;
}

/// Sets the IPv4 flags and fragment-offset field on a built frame and
/// repairs the header checksum. Bit 0x2000 is the MF flag.
private void setIpv4Frag(ubyte[] frame, ushort flagsAndOffset)
{
    writeU16BE(frame[ETH_HLEN + 6 .. ETH_HLEN + 8], flagsAndOffset);
    writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12],
            internetChecksum(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));
}

@("Redirect: an IPv4 ICMP Redirect gets no reply and changes no state")
unittest
{
    SecEnv e;
    assert(e.setup(false, false));
    ubyte[1514] rx;
    ubyte[1514] tx;

    // Host redirect (type 5 code 1) naming the peer as new gateway.
    immutable size_t frameLen = ETH_HLEN + 56; // 20 IP + 8 + 12 + 16 quoted
    rx[0 .. frameLen] = 0;
    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IP);
    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.totalLength(56); // 20 IP + 36 ICMP body
    ip.ttl = 64;
    ip.protocol = IPPROTO_ICMP;
    ip.srcAddr = PEER_IP;
    ip.dstAddr = LOCAL_IP;
    auto fs = MutPacketSlice(rx[0 .. ETH_HLEN + IPV4_HLEN_MIN]);
    assert(writeEthHeader(fs, eth) && writeIpv4Header(fs, ip));
    immutable size_t io = ETH_HLEN + IPV4_HLEN_MIN;
    rx[io] = ICMP_REDIRECT;
    rx[io + 1] = 1;
    rx[io + 4 .. io + 8] = PEER_IP[]; // new gateway
    rx[io + 8 .. io + 12] = PEER_IP[]; // destination host
    static immutable ubyte[4] netmask = [255, 255, 255, 0];
    rx[io + 12 .. io + 16] = netmask[]; // netmask
    rx[io + 16] = 0x45; // quoted header start (RFC 792 §4)
    writeU16BE(rx[io + 2 .. io + 4], internetChecksum(rx[io .. io + 36]));
    writeU16BE(rx[ETH_HLEN + 10 .. ETH_HLEN + 12],
            internetChecksum(rx[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));

    auto r = e.stack.receiveFrame(rx[0 .. frameLen], 4000, tx[]);
    assert(r.event == Ipv4RxEvent.dropped);
    assert(r.txLen == 0);
    // No PMTU entry and no ARP change: the redirect is inert.
    assert(e.stack.pmtu.getMtu(PEER_IP, 1500, 4000) == 1500);
    ubyte[6] mac;
    assert(e.stack.arp.lookup(PEER_IP, 4001, mac));
    assert(mac == PEER_MAC);
}

@("Redirect: an ICMPv6 Redirect type 137 is ignored without a reply")
unittest
{
    auto stack = makeStack6();
    ubyte[1514] rx;
    ubyte[1514] tx;
    immutable size_t icmpLen = 24; // 8 fixed bytes + 16-byte target
    immutable size_t frameLen = ETH_HLEN + IPV6_HLEN + icmpLen;
    rx[0 .. frameLen] = 0;
    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IPV6);
    Ipv6Header ip6;
    ip6.setVerTcFlow(6, 0, 0);
    ip6.payloadLength = cast(ushort) icmpLen;
    ip6.nextHeader = IPPROTO_ICMPV6;
    ip6.hopLimit = 64;
    ip6.srcAddr = PEER_IP6;
    ip6.dstAddr = LOCAL_IP6;
    auto fs = MutPacketSlice(rx[0 .. ETH_HLEN + IPV6_HLEN]);
    assert(writeEthHeader(fs, eth) && writeIpv6Header(fs, ip6));
    immutable size_t io = ETH_HLEN + IPV6_HLEN;
    rx[io] = ICMPV6_REDIRECT;
    rx[io + 8 .. io + 24] = PEER_IP6[]; // target address
    writeU16BE(rx[io + 2 .. io + 4], icmpv6Checksum(PEER_IP6, LOCAL_IP6, rx[io .. io + icmpLen]));

    auto r = stack.receiveFrame(rx[0 .. frameLen], 4000, tx[]);
    assert(r.event == Ipv6RxEvent.dropped);
    assert(r.txLen == 0);
    assert(stack.pmtu.getMtu(PEER_IP6, 1500, 4000) == 1500);
}

@("Ghost ACK: an ACK below SND.UNA or above SND.NXT never moves SND.UNA")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);
    ubyte[1514] rx;
    ubyte[1514] tx;
    immutable uint iss = handshakeIss(e.tbl, 47500, 1000, 500, tx[]);
    int cfd;
    ubyte[4] peerOut;
    ushort peerPort;
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.ok);
    static immutable ubyte[4] data4 = [1, 2, 3, 4];

    uint iss0, una, nxt, rcv;
    assert(e.tbl.seqOf(cfd, iss0, una, nxt, rcv));
    assert(una == iss + 1 && nxt == iss + 1 && rcv == 1001);

    // Data with an ACK far below SND.UNA: the data is in window and
    // delivered, but the stale ACK cannot rewind SND.UNA.
    size_t n = makeTcpDataFrame(PEER_IP, 47500, LOCAL_IP, 8080, 1001,
            iss - 5000, TCP_ACK | TCP_PSH, 16384, data4[], rx[]);
    assert(n > 0);
    assert(e.tbl.ingest(rx[0 .. n], 510, tx[]) == 0);
    assert(e.tbl.seqOf(cfd, iss0, una, nxt, rcv));
    assert(una == iss + 1);
    assert(rcv == 1005);
    ubyte[16] buf;
    size_t rlen;
    assert(e.tbl.recv(cfd, buf[], rlen) == SocketError.ok);
    assert(rlen == 4 && buf[0 .. 4] == data4[]);

    // A pure ACK far above SND.NXT: ignored, no reply, no state move.
    n = makeTcpDataFrame(PEER_IP, 47500, LOCAL_IP, 8080, 1005, nxt + 100000,
            TCP_ACK, 16384, null, rx[]);
    assert(n > 0);
    assert(e.tbl.ingest(rx[0 .. n], 511, tx[]) == 0);
    assert(e.tbl.seqOf(cfd, iss0, una, nxt, rcv));
    assert(una == iss + 1 && nxt == iss + 1);

    // An ACK equal to SND.UNA also cannot change anything (RFC 5961
    // validation uses strict greater-than).
    n = makeTcpDataFrame(PEER_IP, 47500, LOCAL_IP, 8080, 1005, una,
            TCP_ACK | TCP_PSH, 16384, data4[], rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 512, tx[]);
    assert(e.tbl.seqOf(cfd, iss0, una, nxt, rcv));
    assert(una == iss + 1 && rcv == 1009);
}

@("IPv4 options: a SYN with record-route and timestamp gets an IHL 5 SYN,ACK")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);
    ubyte[1514] rx;
    ubyte[1514] tx;

    // 24 option bytes push IHL to 11: record route, timestamp, NOPs.
    static immutable ubyte[24] ipOpts = [
        0x07, 0x0C, 0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, // record route
        0x06, 0x0A, 0x04, 0x00,
        0, 0, 0, 1, // timestamp
        0x01,
        0x01 // NOP padding
    ];
    size_t n = makeTcpOptFrame(PEER_IP, 47600, LOCAL_IP, 8080, 8000, 0,
            TCP_SYN, 16384, null, ipOpts[], null, 0, rx[]);
    assert(n > 0);
    size_t txLen = e.tbl.ingest(rx[0 .. n], 1200, tx[]);
    assert(txLen > 0);
    // The reply never echoes the options: its header is the minimum.
    assert(parseTxIpv4(tx[0 .. txLen]).ihl() == 5);
    assert(txLen == ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN + 4);

    // The connection still works: options were skipped, not stored.
    TcpHeader sa = parseTxTcp(tx[0 .. txLen]);
    immutable uint iss = sa.seqNum();
    n = makeTcpFrame(PEER_IP, 47600, LOCAL_IP, 8080, 8001, iss + 1, TCP_ACK, 16384, rx[]);
    assert(e.tbl.ingest(rx[0 .. n], 1201, tx[]) == 0);
    int cfd;
    ubyte[4] peerOut;
    ushort peerPort;
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.ok);
    static immutable ubyte[4] data4 = [7, 8, 9, 10];
    n = makeTcpDataFrame(PEER_IP, 47600, LOCAL_IP, 8080, 8001, iss + 1,
            TCP_ACK | TCP_PSH, 16384, data4[], rx[]);
    assert(e.tbl.ingest(rx[0 .. n], 1202, tx[]) == 0);
    ubyte[16] buf;
    size_t rlen;
    assert(e.tbl.recv(cfd, buf[], rlen) == SocketError.ok);
    assert(rlen == 4 && buf[0 .. 4] == data4[]);
}

@("SYN cookie: a replayed ACK respawns a child only after the child is gone")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);
    e.policy.synCookieEnabled = true;
    e.policy.setLoadLevel(3);
    ubyte[1514] rx;
    ubyte[1514] tx;

    // Cookie handshake on port 60010: the SYN,ACK number is the cookie.
    size_t n = makeTcpFrame(PEER_IP, 60010, LOCAL_IP, 8080, 4000, 0, TCP_SYN, 16384, rx[]);
    assert(n > 0);
    assert(e.tbl.ingest(rx[0 .. n], 1000, tx[]) > 0);
    immutable uint cookie = parseTxTcp(tx[0 .. 64]).seqNum();
    n = makeTcpFrame(PEER_IP, 60010, LOCAL_IP, 8080, 4001, cookie + 1, TCP_ACK, 16384, rx[]);
    assert(e.tbl.ingest(rx[0 .. n], 1001, tx[]) == 0);
    assert(e.policy.stats.synCookieValid == 1);
    int cfd;
    ubyte[4] peerOut;
    ushort peerPort;
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.ok);

    // Replay while the child slot lives: it routes to the child, so no
    // second child spawns and the valid counter stays put.
    assert(e.tbl.ingest(rx[0 .. n], 1002, tx[]) == 0);
    assert(e.policy.stats.synCookieValid == 1);
    ubyte[16] buf;
    size_t rlen;
    int cfdDup;
    assert(e.tbl.accept(e.listenFd, cfdDup, peerOut, peerPort) == SocketError.wouldBlock);
    assert(e.tbl.recv(cfd, buf[], rlen) == SocketError.wouldBlock);

    // An edge RST removes the child. The next valid ACK now finds the
    // listener and respawns exactly one child inside the epoch window.
    n = makeTcpFrame(PEER_IP, 60010, LOCAL_IP, 8080, 4001, cookie + 1,
            TCP_RST | TCP_ACK, 16384, rx[]);
    assert(e.tbl.ingest(rx[0 .. n], 1003, tx[]) == 0);
    assert(e.tbl.recv(cfd, buf[], rlen) == SocketError.connReset);
    n = makeTcpFrame(PEER_IP, 60010, LOCAL_IP, 8080, 4001, cookie + 1, TCP_ACK, 16384, rx[]);
    assert(e.tbl.ingest(rx[0 .. n], 1004, tx[]) == 0);
    assert(e.policy.stats.synCookieValid == 2);
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.ok);
}

@("SYN cookie: an ACK replay past the epoch window is rejected and never spawns")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);
    e.policy.synCookieEnabled = true;
    e.policy.setLoadLevel(3);
    ubyte[1514] rx;
    ubyte[1514] tx;

    size_t n = makeTcpFrame(PEER_IP, 60011, LOCAL_IP, 8080, 5000, 0, TCP_SYN, 16384, rx[]);
    assert(n > 0);
    assert(e.tbl.ingest(rx[0 .. n], 1000, tx[]) > 0);
    immutable uint cookie = parseTxTcp(tx[0 .. 64]).seqNum();

    // Three epochs later the cookie epoch bits no longer match.
    n = makeTcpFrame(PEER_IP, 60011, LOCAL_IP, 8080, 5001, cookie + 1, TCP_ACK, 16384, rx[]);
    e.tbl.ingest(rx[0 .. n], 1000 + 3 * SYN_COOKIE_EPOCH_MS, tx[]);
    assert(e.policy.stats.synCookieInvalid == 1);
    assert(e.policy.stats.synCookieValid == 0);
    int cfd;
    ubyte[4] peerOut;
    ushort peerPort;
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.wouldBlock);

    // A fresh handshake inside the window still completes.
    n = makeTcpFrame(PEER_IP, 60012, LOCAL_IP, 8080, 6000, 0, TCP_SYN, 16384, rx[]);
    assert(e.tbl.ingest(rx[0 .. n], 1001, tx[]) > 0);
    immutable uint cookie2 = parseTxTcp(tx[0 .. 64]).seqNum();
    n = makeTcpFrame(PEER_IP, 60012, LOCAL_IP, 8080, 6001, cookie2 + 1, TCP_ACK, 16384, rx[]);
    assert(e.tbl.ingest(rx[0 .. n], 1002, tx[]) == 0);
    assert(e.policy.stats.synCookieValid == 1);
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.ok);
}

@("Forged ICMP: ICMP errors never reach socket state or the read queue")
unittest
{
    // v4: a valid in-window quote clamps PMTU only. The live socket
    // keeps its sequence state and still delivers later data.
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);
    ubyte[1514] rx;
    ubyte[1514] tx;
    immutable uint iss = handshakeIss(e.tbl, 47700, 1000, 500, tx[]);
    int cfd;
    ubyte[4] peerOut;
    ushort peerPort;
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.ok);
    static immutable ubyte[4] data4 = [1, 2, 3, 4];
    // Put four bytes in flight so the send window is non-empty and a
    // quoted sequence can be checked against it.
    size_t written, segLen;
    assert(e.tbl.send(cfd, data4[], 505, tx[], written, segLen) == SocketError.ok);
    size_t n = makeFragNeededFrame(PEER_IP, 1400, IPPROTO_TCP, LOCAL_IP, 8080,
            PEER_IP, peerPort, iss + 1, rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 510, tx[]);
    assert(e.stack.pmtu.getMtu(PEER_IP, 1500, 510) == 1400);
    uint iss0, una, nxt, rcv;
    assert(e.tbl.seqOf(cfd, iss0, una, nxt, rcv));
    assert(una == iss + 1 && nxt == iss + 5 && rcv == 1001);
    ubyte[16] buf;
    size_t rlen;
    n = makeTcpDataFrame(PEER_IP, 47700, LOCAL_IP, 8080, 1001, iss + 1,
            TCP_ACK | TCP_PSH, 16384, data4[], rx[]);
    assert(e.tbl.ingest(rx[0 .. n], 511, tx[]) == 0);
    assert(e.tbl.recv(cfd, buf[], rlen) == SocketError.ok);
    assert(rlen == 4 && buf[0 .. 4] == data4[]);

    // Cross-family: a v4 quote naming the ports of a live v6
    // connection matches nothing, because v6 slots live in the v6
    // tuple domain only.
    SecEnv6 e6;
    assert(e6.setup());
    assert(e6.listenLocal6() >= 0);
    immutable uint iss6 = handshakeIss6(e6.tbl, 47800, 2000, 500, tx[]);
    int cfd6;
    ubyte[16] peerOut6;
    assert(e6.tbl.acceptV6(e6.listenFd6, cfd6, peerOut6, peerPort) == SocketError.ok);
    n = makeFragNeededFrame(PEER_IP, 1400, IPPROTO_TCP, LOCAL_IP, 443, PEER_IP, 47800, 2001, rx[]);
    assert(n > 0);
    e6.tbl.ingest(rx[0 .. n], 512, tx[]);
    assert(e6.stack4.pmtu.getMtu(PEER_IP, 1500, 512) == 1500);
    assert(e6.stack6.pmtu.getMtu(PEER_IP6, 1500, 512) == 1500);
    assert(e6.tbl.seqOf(cfd6, iss0, una, nxt, rcv));
    assert(una == iss6 + 1 && nxt == iss6 + 1 && rcv == 2001);
    n = makeTcp6DataFrame(47800, 443, 2001, iss6 + 1, TCP_ACK | TCP_PSH, 16384, data4[], rx[]);
    assert(e6.tbl.ingest(rx[0 .. n], 513, tx[]) == 0);
    assert(e6.tbl.recv(cfd6, buf[], rlen) == SocketError.ok);
    assert(rlen == 4 && buf[0 .. 4] == data4[]);
}

@("Fragments: IPv4 fragments never reach transport handling")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);
    ubyte[1514] rx;
    ubyte[1514] tx;
    immutable uint iss = handshakeIss(e.tbl, 47900, 1000, 500, tx[]);
    int cfd;
    ubyte[4] peerOut;
    ushort peerPort;
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.ok);
    static immutable ubyte[4] data4 = [1, 2, 3, 4];

    // A SYN carrying MF must not create a second child.
    size_t n = makeTcpFrame(PEER_IP, 47910, LOCAL_IP, 8080, 3000, 0, TCP_SYN, 16384, rx[]);
    assert(n > 0);
    setIpv4Frag(rx[0 .. n], 0x2000); // MF set, offset 0
    assert(e.tbl.ingest(rx[0 .. n], 510, tx[]) == 0);
    int cfdFrag;
    assert(e.tbl.accept(e.listenFd, cfdFrag, peerOut, peerPort) == SocketError.wouldBlock);

    // Data with MF set or a nonzero offset is dropped silently on the
    // live connection; receive-buffer state cannot move.
    uint iss0, una, nxt, rcv;
    assert(e.tbl.seqOf(cfd, iss0, una, nxt, rcv));
    n = makeTcpDataFrame(PEER_IP, 47900, LOCAL_IP, 8080, 1001, iss + 1,
            TCP_ACK | TCP_PSH, 16384, data4[], rx[]);
    assert(n > 0);
    setIpv4Frag(rx[0 .. n], 0x2000);
    assert(e.tbl.ingest(rx[0 .. n], 511, tx[]) == 0);
    assert(e.tbl.seqOf(cfd, iss0, una, nxt, rcv));
    assert(rcv == 1001);
    n = makeTcpDataFrame(PEER_IP, 47900, LOCAL_IP, 8080, 1001, iss + 1,
            TCP_ACK | TCP_PSH, 16384, data4[], rx[]);
    setIpv4Frag(rx[0 .. n], 1); // offset 8 bytes, MF clear
    assert(e.tbl.ingest(rx[0 .. n], 512, tx[]) == 0);
    assert(e.tbl.seqOf(cfd, iss0, una, nxt, rcv));
    assert(rcv == 1001);

    // A tiny 8-byte tail fragment is dropped at the IPv4 layer.
    n = makeTcpDataFrame(PEER_IP, 47900, LOCAL_IP, 8080, 1005, iss + 1, TCP_ACK,
            16384, data4[0 .. 2], rx[]);
    assert(n > 0);
    setIpv4Frag(rx[0 .. n], 0x0001); // offset 8, last fragment
    assert(e.tbl.ingest(rx[0 .. n], 513, tx[]) == 0);

    // Unfragmented data still flows: the connection stayed intact.
    n = makeTcpDataFrame(PEER_IP, 47900, LOCAL_IP, 8080, 1001, iss + 1,
            TCP_ACK | TCP_PSH, 16384, data4[], rx[]);
    assert(e.tbl.ingest(rx[0 .. n], 514, tx[]) == 0);
    ubyte[16] buf;
    size_t rlen;
    assert(e.tbl.recv(cfd, buf[], rlen) == SocketError.ok);
    assert(rlen == 4 && buf[0 .. 4] == data4[]);
}

@("Fragments: an IPv6 Fragment Header drops silently end to end")
unittest
{
    auto stack = makeStack6();
    ubyte[1514] rx;
    ubyte[1514] tx;

    // Echo request behind an atomic Fragment Header (offset 0, MF 0).
    immutable size_t icmpLen = 12;
    immutable size_t frameLen = ETH_HLEN + IPV6_HLEN + 8 + icmpLen;
    rx[0 .. frameLen] = 0;
    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IPV6);
    Ipv6Header ip6;
    ip6.setVerTcFlow(6, 0, 0);
    ip6.payloadLength = cast(ushort)(8 + icmpLen);
    ip6.nextHeader = IPPROTO_FRAGMENT;
    ip6.hopLimit = 64;
    ip6.srcAddr = PEER_IP6;
    ip6.dstAddr = LOCAL_IP6;
    auto fs = MutPacketSlice(rx[0 .. ETH_HLEN + IPV6_HLEN]);
    assert(writeEthHeader(fs, eth) && writeIpv6Header(fs, ip6));
    immutable size_t fo = ETH_HLEN + IPV6_HLEN;
    rx[fo] = IPPROTO_ICMPV6; // next header after the fragment header
    immutable size_t io = fo + 8;
    rx[io] = ICMPV6_ECHO_REQUEST;
    writeU16BE(rx[io + 4 .. io + 6], 0x1111);
    auto r = stack.receiveFrame(rx[0 .. frameLen], 500, tx[]);
    assert(r.event == Ipv6RxEvent.dropped);
    assert(r.txLen == 0);

    // A Fragment Header deeper in the chain is a duplicate shape and
    // drops silently as well at walker level.
    ip6.nextHeader = IPPROTO_DSTOPTS;
    static immutable ubyte[16] chain = [
        IPPROTO_FRAGMENT, 0, 1, 0, 0, 0, 0, 0, // PadN then next FH
        IPPROTO_TCP, 0, 0, 0, 0, 0, 0,
        0 // fragment header body
    ];
    assert(walkIpv6ExtHeaders(ip6, chain[]).verdict == ExtHdrVerdict.dropSilent);
}

/// Asserts the stack stayed silent or answered with a pure ACK.
private void assertAckOrSilent(size_t txLen, const(ubyte)[] tx)
{
    if (txLen == 0)
        return;
    assert(parseTxTcp(tx[0 .. txLen]).flags == TCP_ACK);
}

@("URG: urgent data arrives in band and the urgent pointer is ignored")
unittest
{
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);
    ubyte[1514] rx;
    ubyte[1514] tx;
    immutable uint iss = handshakeIss(e.tbl, 48000, 7000, 1100, tx[]);
    int cfd;
    ubyte[4] peerOut;
    ushort peerPort;
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.ok);
    static immutable ubyte[4] data4 = [1, 2, 3, 4];

    // A PSH segment with URG and urgent pointer 1: the four bytes are
    // ordinary in-band data. No out-of-band split exists.
    size_t n = makeTcpOptFrame(PEER_IP, 48000, LOCAL_IP, 8080, 7001, iss + 1,
            TCP_ACK | TCP_PSH | TCP_URG, 16384, data4[], null, null, 1, rx[]);
    assert(n > 0);
    assert(e.tbl.ingest(rx[0 .. n], 1102, tx[]) == 0);
    uint iss0, una, nxt, rcv;
    assert(e.tbl.seqOf(cfd, iss0, una, nxt, rcv));
    assert(una == iss + 1 && rcv == 7005);
    ubyte[16] buf;
    size_t rlen;
    assert(e.tbl.recv(cfd, buf[], rlen) == SocketError.ok);
    assert(rlen == 4 && buf[0 .. 4] == data4[]);

    // Normal flow continues after the urgent segment. The delayed-ACK
    // rule may flush the pending ACK for the first segment here.
    n = makeTcpDataFrame(PEER_IP, 48000, LOCAL_IP, 8080, 7005, iss + 1,
            TCP_ACK | TCP_PSH, 16384, data4[], rx[]);
    assertAckOrSilent(e.tbl.ingest(rx[0 .. n], 1103, tx[]), tx[]);
    assert(e.tbl.recv(cfd, buf[], rlen) == SocketError.ok);
    assert(rlen == 4 && buf[0 .. 4] == data4[]);
}

@("Ext chain: a Param Problem pointer past byte 255 stays exact")
unittest
{
    // Seven 32-byte Destination Options headers plus one 40-byte
    // header. Depth 8 equals IPV6_MAX_EXT_HEADERS and must be walked.
    static assert(IPV6_MAX_EXT_HEADERS == 8);
    ubyte[272] chain = 0;
    foreach (i; 0 .. 7)
    {
        chain[i * 32 + 0] = IPPROTO_DSTOPTS;
        chain[i * 32 + 1] = 3; // 32 bytes
        chain[i * 32 + 2] = 1; // PadN
        chain[i * 32 + 3] = 28;
    }
    chain[7 * 32 + 0] = IPPROTO_ICMPV6;
    chain[7 * 32 + 1] = 4; // 40 bytes
    chain[7 * 32 + 2] = 0x85; // unknown option, action bits 10
    chain[7 * 32 + 3] = 0;
    chain[7 * 32 + 4] = 1; // PadN fills the header
    chain[7 * 32 + 5] = cast(ubyte)(7 * 32 + 40 - (7 * 32 + 4));

    Ipv6Header ip6;
    ip6.setVerTcFlow(6, 0, 0);
    ip6.hopLimit = 64;
    ip6.nextHeader = IPPROTO_DSTOPTS;
    ip6.dstAddr = LOCAL_IP6;
    auto w = walkIpv6ExtHeaders(ip6, chain[0 .. 264]);
    assert(w.verdict == ExtHdrVerdict.dropParamProb2);
    assert(w.paramProblemCode == ICMPV6_PP_UNKNOWN_OPT);
    // 40 fixed bytes + 224 chain bytes + 2 into the final header.
    assert(w.paramProblemOffset == 266);

    // One deeper shape (8 headers, 48-byte tail) puts the option at
    // packet offset 268. A u8 pointer field would report 12 here.
    ubyte[272] chainB = 0;
    chainB[0 .. 224] = chain[0 .. 224];
    chainB[7 * 32 + 0] = IPPROTO_ICMPV6;
    chainB[7 * 32 + 1] = 5; // 48 bytes
    chainB[7 * 32 + 2] = 1; // PadN
    chainB[7 * 32 + 3] = 0;
    chainB[7 * 32 + 4] = 0x85;
    chainB[7 * 32 + 5] = 0;
    chainB[7 * 32 + 6] = 1;
    chainB[7 * 32 + 7] = cast(ubyte)(272 - (7 * 32 + 6));
    auto wB = walkIpv6ExtHeaders(ip6, chainB[]);
    assert(wB.verdict == ExtHdrVerdict.dropParamProb2);
    assert(wB.paramProblemOffset == 268);

    // End to end: the Param Problem reply carries the exact pointer.
    auto stack = makeStack6();
    ubyte[1514] rx;
    ubyte[1514] tx;
    immutable size_t icmpLen = 12;
    immutable size_t frameLen = ETH_HLEN + IPV6_HLEN + 264 + icmpLen;
    rx[0 .. frameLen] = 0;
    EthHeader eth;
    eth.dstMac = LOCAL_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IPV6);
    ip6.payloadLength = cast(ushort)(264 + icmpLen);
    ip6.srcAddr = PEER_IP6;
    auto fs = MutPacketSlice(rx[0 .. ETH_HLEN + IPV6_HLEN]);
    assert(writeEthHeader(fs, eth) && writeIpv6Header(fs, ip6));
    rx[ETH_HLEN + IPV6_HLEN .. ETH_HLEN + IPV6_HLEN + 264] = chain[0 .. 264];
    immutable size_t io = ETH_HLEN + IPV6_HLEN + 264;
    rx[io] = ICMPV6_ECHO_REQUEST;
    writeU16BE(rx[io + 4 .. io + 6], 0x2222);
    auto r = stack.receiveFrame(rx[0 .. frameLen], 3000, tx[]);
    assert(r.event == Ipv6RxEvent.icmpv6ErrorTx);
    assert(r.txLen > 0);
    immutable size_t t = ETH_HLEN + IPV6_HLEN;
    assert(tx[t] == ICMPV6_PARAM_PROBLEM);
    assert(tx[t + 1] == ICMPV6_PP_UNKNOWN_OPT);
    immutable uint ptr = (cast(uint) tx[t + 4] << 24) | (
            cast(uint) tx[t + 5] << 16) | (cast(uint) tx[t + 6] << 8) | tx[t + 7];
    assert(ptr == 266);
}

@("SACK: a five-block reversed option cannot break the scoreboard or the connection")
unittest
{
    // Unit level: reversed, empty, and over-full inserts cannot push
    // the scoreboard past MAX_SACK_BLOCKS blocks.
    SackScoreboard sb;
    assert(!sb.insert(200, 100)); // backwards
    assert(!sb.insert(150, 150)); // empty
    foreach (k; 0 .. 12)
    {
        // Disjoint MSS-48-shaped slivers: the newest four must stay.
        assert(sb.insert(cast(uint)(1000 + k * 1000), cast(uint)(1048 + k * 1000)));
    }
    assert(sb.n == MAX_SACK_BLOCKS);
    assert(sb.blocks[3].left == 12000); // rightmost block never dropped
    foreach (k; 0 .. cast(int) sb.n - 1)
    {
        assert(sb.blocks[k].left < sb.blocks[k].right);
        assert(sb.blocks[k].right <= sb.blocks[k + 1].left);
    }
    static assert(MAX_SACK_BLOCKS == 4);

    // Socket level: MSS 48 handshake, then a five-block reversed SACK
    // option and a legal-length reversed block. The oversized option
    // is ignored by the parser. Either way the connection stays
    // recoverable and in-window data is delivered.
    SecEnv e;
    assert(e.setup(true, true));
    assert(e.listenLocal() >= 0);
    ubyte[1514] rx;
    ubyte[1514] tx;
    static immutable ubyte[4] mss48 = [2, 4, 0, 48];
    size_t n = makeTcpOptFrame(PEER_IP, 48100, LOCAL_IP, 8080, 9000, 0,
            TCP_SYN, 16384, null, null, mss48[], 0, rx[]);
    assert(n > 0);
    size_t txLen = e.tbl.ingest(rx[0 .. n], 1300, tx[]);
    assert(txLen > 0);
    immutable uint iss = parseTxTcp(tx[0 .. txLen]).seqNum();
    n = makeTcpFrame(PEER_IP, 48100, LOCAL_IP, 8080, 9001, iss + 1, TCP_ACK, 16384, rx[]);
    assert(e.tbl.ingest(rx[0 .. n], 1301, tx[]) == 0);
    int cfd;
    ubyte[4] peerOut;
    ushort peerPort;
    assert(e.tbl.accept(e.listenFd, cfd, peerOut, peerPort) == SocketError.ok);

    // A 60-byte TCP header holds only 40 option bytes. The option
    // claims length 42 with five reversed blocks, so its body runs
    // past the header: the parser must not read out of bounds.
    ubyte[40] sack5 = 0;
    sack5[0] = 4;
    sack5[1] = 42;
    foreach (k; 0 .. 5)
    {
        immutable size_t o = 2 + k * 8;
        if (o + 8 > sack5.length)
            break; // the last block is cut by the header bound
        writeU32BE(sack5[o .. o + 4], 7000 + k);
        writeU32BE(sack5[o + 4 .. o + 8], 7000 - k); // reversed
    }
    static immutable ubyte[12] sackRev = [4, 10, 0, 0, 2, 0, 0, 0, 1, 124, 1, 1];
    static immutable ubyte[4] data4 = [1, 2, 3, 4];
    uint iss0, una, nxt, rcv;
    assert(e.tbl.seqOf(cfd, iss0, una, nxt, rcv));

    n = makeTcpOptFrame(PEER_IP, 48100, LOCAL_IP, 8080, rcv, iss + 1,
            TCP_ACK | TCP_PSH, 16384, data4[], null, sack5[], 0, rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 1302, tx[]);

    n = makeTcpOptFrame(PEER_IP, 48100, LOCAL_IP, 8080, rcv, iss + 1, TCP_ACK,
            16384, null, null, sackRev[], 0, rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 1303, tx[]);

    // Whatever path the options took, the next in-window segment at
    // the live RCV.NXT is delivered and the socket still works.
    assert(e.tbl.seqOf(cfd, iss0, una, nxt, rcv));
    n = makeTcpOptFrame(PEER_IP, 48100, LOCAL_IP, 8080, rcv, iss + 1,
            TCP_ACK | TCP_PSH, 16384, data4[], null, null, 0, rx[]);
    assert(n > 0);
    e.tbl.ingest(rx[0 .. n], 1304, tx[]);
    ubyte[16] buf;
    size_t rlen;
    assert(e.tbl.recv(cfd, buf[], rlen) == SocketError.ok);
    assert(rlen >= 4 && buf[0 .. 4] == data4[]);
    assert(e.tbl.seqOf(cfd, iss0, una, nxt, rcv));
    assert(una == iss + 1);
}
