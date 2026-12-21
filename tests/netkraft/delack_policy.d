// Delayed-ACK policy tests for ticket 09ca57b694.
//
// QEMU user-netting (SLIRP) relays host->guest TCP one segment per
// peer ACK: its tcp_output sends a single segment per call and
// re-arms on the ACK. Behind that relay the shipped every-2-segments
// rule can never fire, because the guest only ever sees one unacked
// segment at a time. Every multi-segment request therefore waits out
// the full 200 ms delayed-ACK timeout on one segment boundary: the
// go-httpbin and nginx samples lost ~200 ms per POST or large GET.
//
// The fix exposes SocketTable.setPolicy, so a sample raises
// delackEveryNSegs to 1 (acknowledge every data segment) on the
// loopback relay shape. These tests pin both halves: the shipped
// default still defers one data segment ACK, and the raised policy
// acknowledges the same segment on the spot.
module netkraft.delack_policy;

import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp.endpoint : TcpEndpoint;
import netkraft.net.udp.endpoint : UdpEndpoint;
import netkraft.meta.config : DeterminizationPolicy, defaultPolicy;
import netkraft.net.wire.checksum : internetChecksum, tcpChecksum;
import netkraft.net.wire.endian : readU32BE, writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPV4_HLEN_MIN, IPPROTO_TCP, Ipv4Header,
    TCP_ACK, TCP_HLEN_MIN, TCP_PSH, TCP_SYN, TcpHeader, writeEthHeader,
    writeIpv4Header, writeTcpHeader;
import netkraft.net.wire.slice : MutPacketSlice;
import netkraft.posix.socket : SocketError, SocketTable, SocketType;
import netkraft.proto.types : TcpState;

private struct AckEnv
{
@safe @nogc nothrow:
    Ipv4Stack stack;
    UdpEndpoint udp;
    TcpEndpoint tcp;
    SocketTable tbl;
    static immutable ubyte[4] localIp = [10, 0, 2, 15];
    static immutable ubyte[4] peerIp = [10, 0, 2, 2];
    static immutable ubyte[6] localMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

    bool setup()
    {
        Ipv4Config cfg;
        cfg.localIp = localIp;
        cfg.netmask = [255, 255, 255, 0];
        cfg.gateway = peerIp;
        cfg.localMac = localMac;
        if (!stack.init(cfg))
            return false;
        // Loopback identities share one MAC on this virtual link.
        stack.arp.update(localIp, localMac, 1);
        stack.arp.update(peerIp, localMac, 1);
        return tbl.link(&stack, &udp, &tcp);
    }
}

/// Builds one Ethernet/IPv4/TCP peer frame with correct checksums.
private size_t makeAckFrame(const ref ubyte[4] srcIp, const ref ubyte[4] dstIp,
        ushort srcPort, ushort dstPort, uint seq, uint ack, ubyte flags,
        const(ubyte)[] payload, ubyte[] frame)
{
    immutable size_t tcpLen = TCP_HLEN_MIN + payload.length;
    immutable size_t totalLen = IPV4_HLEN_MIN + tcpLen;
    immutable size_t frameLen = ETH_HLEN + totalLen;
    if (frame.length < frameLen)
        return 0;

    EthHeader eth;
    eth.dstMac = AckEnv.localMac;
    eth.srcMac = AckEnv.localMac;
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
    th.setDataOffset(cast(ubyte)(TCP_HLEN_MIN / 4));
    th.flags = flags;
    th.window(8192);
    th.checksum(0);
    th.urgentPtr(0);

    auto fs = MutPacketSlice(frame[0 .. frameLen]);
    if (!writeEthHeader(fs, eth))
        return 0;
    if (!writeIpv4Header(fs, ip))
        return 0;
    immutable size_t tcpStart = ETH_HLEN + IPV4_HLEN_MIN;
    auto ts = MutPacketSlice(frame[tcpStart .. tcpStart + tcpLen]);
    if (!writeTcpHeader(ts, th))
        return 0;
    if (!ts.writeBytes(payload))
        return 0;
    writeU16BE(frame[tcpStart + 16 .. tcpStart + 18], tcpChecksum(srcIp, dstIp,
            frame[tcpStart .. tcpStart + tcpLen]));
    writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12],
            internetChecksum(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));
    return frameLen;
}

/// Connects to port 8099 and answers the SYN with a SYN,ACK. Returns
/// the stack ISN in `iss` and the peer SYN sequence in `peerSeq`.
private void establish(ref AckEnv e, int cli, ref uint iss, ref uint peerSeq)
{
    ubyte[1514] txBuf;
    size_t txLen;
    peerSeq = 4_000_000U;
    assert(e.tbl.connect(cli, e.localIp, 8099, 1000, txBuf[], txLen) == SocketError.wouldBlock);
    uint sndUna, sndNxt, rcvNxt;
    assert(e.tbl.seqOf(cli, iss, sndUna, sndNxt, rcvNxt));
    ubyte[1514] frame;
    immutable size_t flen = makeAckFrame(e.localIp, e.localIp, 8099,
            e.tbl.localPortOf(cli), peerSeq, iss + 1, TCP_SYN | TCP_ACK, null, frame[]);
    assert(flen > 0);
    assert(e.tbl.ingest(frame[0 .. flen], 1010, txBuf[]) > 0);
    TcpState st;
    assert(e.tbl.stateOf(cli, st) && st == TcpState.ESTABLISHED);
}

/// Ingests one in-order data segment from the established peer.
private size_t ingestData(ref AckEnv e, int cli, uint peerSeq, uint ack,
        const(ubyte)[] payload, ulong ms, ubyte[] reply)
{
    ubyte[1514] frame;
    immutable size_t flen = makeAckFrame(e.localIp, e.localIp, 8099,
            e.tbl.localPortOf(cli), peerSeq, ack, TCP_ACK | TCP_PSH, payload, frame[]);
    assert(flen > 0);
    return e.tbl.ingest(frame[0 .. flen], ms, reply);
}

@("setPolicy validates: a zero timeout or a zero segment rule is rejected")
unittest
{
    AckEnv e;
    assert(e.setup());

    DeterminizationPolicy bad = defaultPolicy;
    bad.delackTimeoutMs = 0;
    assert(!e.tbl.setPolicy(bad));

    DeterminizationPolicy worse = defaultPolicy;
    worse.delackEveryNSegs = 0;
    assert(!e.tbl.setPolicy(worse));

    DeterminizationPolicy ok = defaultPolicy;
    ok.delackEveryNSegs = 1;
    assert(e.tbl.setPolicy(ok));
}

@("the shipped default defers the ACK of one data segment [85f7fd8cdb]")
unittest
{
    AckEnv e;
    assert(e.setup());
    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss, peerSeq;
    establish(e, cli, iss, peerSeq);

    // One 4-byte data segment, no application send queued: the
    // default every-2-segments rule cannot fire on a lone segment,
    // so the ACK is held and tt_delack runs the timeout.
    ubyte[1514] reply;
    static immutable ubyte[4] payload = ['d', 'a', 't', 'a'];
    assert(ingestData(e, cli, peerSeq + 1, iss + 1, payload[], 2010, reply[]) == 0);
    assert(e.tbl.pendingAckOf(cli));

    ubyte[8] data;
    size_t n;
    assert(e.tbl.recv(cli, data[], n) == SocketError.ok);
    assert(n == 4 && data[0 .. 4] == payload[]);
}

@("delackEveryNSegs=1 acknowledges one data segment on the spot [09ca57b694]")
unittest
{
    AckEnv e;
    assert(e.setup());
    DeterminizationPolicy pol = defaultPolicy;
    pol.delackEveryNSegs = 1; // the QEMU user-netting relay shape
    assert(e.tbl.setPolicy(pol));

    int cli = e.tbl.socket(SocketType.stream);
    assert(cli >= 0);
    uint iss, peerSeq;
    establish(e, cli, iss, peerSeq);

    // The same lone data segment must now be acknowledged inside the
    // ingest call: the ACK rides the emitted frame, nothing is held.
    ubyte[1514] reply;
    static immutable ubyte[4] payload = ['d', 'a', 't', 'a'];
    immutable size_t rlen = ingestData(e, cli, peerSeq + 1, iss + 1, payload[], 2010, reply[]);
    assert(rlen > TCP_HLEN_MIN);
    assert(!e.tbl.pendingAckOf(cli));

    immutable size_t tcpStart = ETH_HLEN + IPV4_HLEN_MIN;
    assert((reply[tcpStart + 13] & TCP_ACK) != 0);
    uint ackVal;
    assert(readU32BE(reply[tcpStart + 8 .. tcpStart + 12], ackVal));
    assert(ackVal == peerSeq + 1 + payload.length);
}
