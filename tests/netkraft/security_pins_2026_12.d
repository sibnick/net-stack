// Security pattern pins for the 2026-12 stack evaluation
// (wiki Security-Vuln-Eval-2026-12). One section per fix ticket:
// RFC 1948 keyed ISN (3d4afcaed1), RFC 5927 PMTU quote validation
// (3610db37d5), RFC 6864 zero TX Identification (f8518e704f), ICMP
// and ICMPv6 echo reply budgets (3294993c24), and RFC 5961
// per-connection challenge-ACK throttling (b95ce8f8d8).
module netkraft.security_pins_2026_12;

import netkraft.net.classify : PolicyState, SYN_COOKIE_EPOCH_MS, computeKeyedIsn;
import netkraft.net.flow_table : FlowTuple;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp.endpoint : TcpEndpoint;
import netkraft.net.udp.endpoint : UdpEndpoint;
import netkraft.net.wire.checksum : internetChecksum, tcpChecksum;
import netkraft.net.wire.endian : writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPV4_HLEN_MIN, IPPROTO_TCP, Ipv4Header,
    TCP_ACK, TCP_HLEN_MIN, TCP_PSH, TCP_RST, TCP_SYN, TcpHeader, parseIpv4Header,
    parseTcpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;
import netkraft.posix.socket;

@safe @nogc nothrow:

private immutable ubyte[4] LOCAL_IP = [10, 0, 2, 15];
private immutable ubyte[6] LOCAL_MAC = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
private immutable ubyte[4] PEER_IP = [10, 0, 2, 2];
private immutable ubyte[6] PEER_MAC = [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC];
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
