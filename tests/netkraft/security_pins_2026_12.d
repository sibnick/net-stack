// Security pattern pins for the 2026-12 stack evaluation
// (wiki Security-Vuln-Eval-2026-12). One section per fix ticket:
// RFC 1948 keyed ISN (3d4afcaed1), RFC 5927 PMTU quote validation
// (3610db37d5), RFC 6864 zero TX Identification (f8518e704f), ICMP
// and ICMPv6 echo reply budgets (3294993c24), and RFC 5961
// per-connection challenge-ACK throttling (b95ce8f8d8).
module netkraft.security_pins_2026_12;

import netkraft.net.classify : PolicyState, SYN_COOKIE_EPOCH_MS, computeKeyedIsn;
import netkraft.net.flow_table : FlowTuple;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4RxEvent, Ipv4Stack;
import netkraft.net.ipv4.icmp : ICMP_CODE_FRAG_NEEDED;
import netkraft.net.ipv4.pmtu : IPV4_MIN_MTU;
import netkraft.net.ipv6.dispatch : Ipv6Config, Ipv6RxEvent, Ipv6Stack;
import netkraft.net.tcp.endpoint : TcpEndpoint;
import netkraft.net.udp.endpoint : UdpEndpoint;
import netkraft.net.wire.checksum : icmpv6Checksum, internetChecksum,
    ipv6TransportChecksum, tcpChecksum;
import netkraft.net.wire.endian : writeU16BE, writeU32BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, ETH_P_IPV6, EthHeader, ICMP_DEST_UNREACH, ICMP_ECHO_REPLY,
    ICMP_ECHO_REQUEST, IPPROTO_ICMP, IPV4_HLEN_MIN, IPPROTO_TCP, IPPROTO_UDP,
    Ipv4Header, TCP_ACK, TCP_HLEN_MIN, TCP_PSH, TCP_RST,
    TCP_SYN, TcpHeader, parseIpv4Header, parseTcpHeader, writeEthHeader,
    writeIpv4Header, writeTcpHeader;
import netkraft.net.wire.ipv6 : ICMPV6_ECHO_REPLY, ICMPV6_ECHO_REQUEST,
    ICMPV6_PACKET_TOO_BIG, IPPROTO_ICMPV6, IPV6_HLEN, IPV6_MIN_MTU,
    Ipv6Header, writeIpv6Header;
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
    writeU16BE(frame[io + 2 .. io + 4],
            icmpv6Checksum(PEER_IP6, LOCAL_IP6, frame[io .. io + icmpLen]));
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
