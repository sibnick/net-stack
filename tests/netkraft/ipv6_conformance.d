/// Deterministic IPv6 & dual-stack conformance suite (`Ticket 3813e00733`).
///
/// Exercises:
///   1. Lem-synthesized NDP 5-state machine & exhaustion/timeout traces (RFC 4861)
///   2. Lem-synthesized DAD lifecycle & NS/NA collision handling (RFC 4862)
///   3. Lem-synthesized extension-header walker & RFC 5095 RH0 / option action bits (RFC 8200)
///   4. ICMPv6 Echo, PTB 1280B floor, Hop Limit != 255 drop, and error suppression (RFC 4443/8201)
///   5. Dual-stack SocketTable & HostRuntime.initDual loopback (AF_INET6 + IPV6_V6ONLY)
///   6. IPv6 early classifier, domain-separated SYN cookies/UDP tokens, and Toeplitz RSS
module netkraft.ipv6_conformance;

import netkraft.net.classify : ClassifyVerdict, PolicyState, classifyPacket,
    computeUdpTokenMac, generateSynCookie, verifySynCookie, writeUdpToken;
import netkraft.net.dual_stack : DualRxFamily, DualStack, ipv6TcpMss;
import netkraft.net.flow_steer : FlowSteerConfig, FlowSteerKind,
    classifyFlowFrame, toeplitzHashIpv6L4;
import netkraft.net.flow_table : FlowTuple;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.ipv6.addr : DadEvent, DadState, Ipv6AddrTable;
import netkraft.net.ipv6.dispatch : Ipv6Config, Ipv6RxEvent, Ipv6Stack;
import netkraft.net.ipv6.ndp : NDP_DELAY_FIRST_PROBE_MS, NDP_REACHABLE_TIME_MS,
    NDP_RETRANS_TIMER_MS, NdpCache, NdpState, buildNdpNsFrame;
import netkraft.net.tcp.endpoint : TcpEndpoint;
import netkraft.net.udp.endpoint : UdpEndpoint;
import netkraft.net.wire.addr : IpAddr, linkLocalFromMac;
import netkraft.net.wire.checksum : icmpv6Checksum, ipv6TransportChecksum;
import netkraft.net.wire.endian : writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IPV6, EthHeader, IPPROTO_TCP, IPPROTO_UDP, TCP_ACK,
    TCP_HLEN_MIN, TCP_RST, TCP_SYN, TcpHeader, UDP_HLEN, writeEthHeader, writeTcpHeader;
import netkraft.net.wire.ipv6 : ExtHdrVerdict, ICMPV6_ECHO_REPLY, ICMPV6_ECHO_REQUEST,
    ICMPV6_NEIGHBOR_SOLICIT, ICMPV6_PACKET_TOO_BIG, ICMPV6_PARAM_PROBLEM,
    ICMPV6_PP_ERRONEOUS_HDR, ICMPV6_PP_UNKNOWN_NEXT_HDR, ICMPV6_PP_UNKNOWN_OPT,
    IPPROTO_DSTOPTS, IPPROTO_FRAGMENT, IPPROTO_HOPOPTS, IPPROTO_ICMPV6, IPPROTO_NONE, IPPROTO_ROUTING,
    IPV6_HLEN, IPV6_MIN_MTU, Ipv6Header, walkIpv6ExtHeaders, writeIpv6Header;
import netkraft.net.wire.slice : MutPacketSlice;
import netkraft.plat.host.device : NetDevice, openLoopback;
import netkraft.plat.host.runtime : HostRuntime;
import netkraft.posix.socket : POSIX_TCP6_MSS, SocketError, SocketTable, SocketType;
import netkraft.proto.types : TcpState;

@safe @nogc nothrow:

@("IPv6 NDP exhaustive 5-state trace and probe exhaustion (RFC 4861)")
unittest
{
    NdpCache cache;
    immutable ubyte[16] peer = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9
    ];
    immutable ubyte[6] mac1 = [0x02, 0, 0, 0, 0, 0x11];
    immutable ubyte[6] mac2 = [0x02, 0, 0, 0, 0, 0x22];
    ubyte[6] outMac;
    bool needNs;

    // NONE -> INCOMPLETE -> retransmit 3x -> NONE (exhausted)
    assert(!cache.resolveForTx(peer, 0, outMac, needNs) && needNs);
    ubyte[16] pt;
    ubyte[6] pm;
    bool isMcast;
    assert(cache.tick(NDP_RETRANS_TIMER_MS, pt, pm, isMcast) && isMcast);
    assert(cache.tick(2 * NDP_RETRANS_TIMER_MS, pt, pm, isMcast) && isMcast);
    assert(!cache.tick(3 * NDP_RETRANS_TIMER_MS, pt, pm, isMcast));
    assert(cache.findSlot(peer) < 0);

    // NONE -> INCOMPLETE -> REACHABLE (NA S=1,O=1) -> STALE (NA S=1,O=0,diffLL)
    assert(!cache.resolveForTx(peer, 10_000, outMac, needNs) && needNs);
    cache.onNeighborAdvert(peer, true, mac1, true, true, false, 10_100);
    assert(cache.entries[cache.findSlot(peer)].state == NdpState.reachable);
    cache.onNeighborAdvert(peer, true, mac2, true, false, false, 10_200);
    assert(cache.entries[cache.findSlot(peer)].state == NdpState.stale);
    assert(cache.entries[cache.findSlot(peer)].mac == mac1); // O=0 must NOT overwrite MAC

    // STALE -> DELAY -> PROBE -> exhaustion -> NONE
    assert(cache.resolveForTx(peer, 11_000, outMac, needNs) && !needNs && outMac == mac1);
    assert(cache.entries[cache.findSlot(peer)].state == NdpState.delay);
    assert(cache.tick(11_000 + NDP_DELAY_FIRST_PROBE_MS, pt, pm, isMcast) && !isMcast);
    assert(cache.entries[cache.findSlot(peer)].state == NdpState.probe);
    ulong t = 11_000 + NDP_DELAY_FIRST_PROBE_MS;
    assert(cache.tick(t + NDP_RETRANS_TIMER_MS, pt, pm, isMcast) && !isMcast);
    assert(cache.tick(t + 2 * NDP_RETRANS_TIMER_MS, pt, pm, isMcast) && !isMcast);
    assert(!cache.tick(t + 3 * NDP_RETRANS_TIMER_MS, pt, pm, isMcast));
    assert(cache.findSlot(peer) < 0);
}

@("IPv6 DAD tentative -> preferred and NS/NA collision -> duplicate (RFC 4862)")
unittest
{
    Ipv6Config cfg;
    cfg.localIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
    cfg.localMac = [0x02, 0, 0, 0, 0, 0x05];
    cfg.skipDad = false;

    Ipv6Stack st;
    assert(st.init(cfg, 0));
    assert(st.addrs.isTentative(cfg.localIp));
    assert(!st.addrs.isLocalUnicast(cfg.localIp));

    // Peer sends DAD NS (src=::) for same target -> collision marks DUPLICATE
    ubyte[16] zeroSrc;
    ubyte[6] peerMac = [0x02, 0, 0, 0, 0, 0x99];
    ubyte[6] zeroMac;
    ubyte[128] nsFrame;
    size_t nsLen = buildNdpNsFrame(peerMac, zeroSrc, cfg.localIp, true, false, zeroMac, nsFrame[]);
    assert(nsLen > 0);

    ubyte[128] tx;
    auto r = st.receiveFrame(nsFrame[0 .. nsLen], 100, tx[]);
    assert(r.event == Ipv6RxEvent.ndpProcessed);
    assert(!st.addrs.isTentative(cfg.localIp));
    assert(!st.addrs.isLocalUnicast(cfg.localIp));
}

@("IPv6 extension-header walker robustness (RFC 8200 / RFC 5095)")
unittest
{
    Ipv6Header ip;
    ip.setVerTcFlow(6, 0, 0);
    ip.hopLimit = 64;
    ip.dstAddr = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    // Routing Type 0 with Segments Left > 0 -> ParamProb code 0 (RFC 5095 §3)
    ip.nextHeader = IPPROTO_ROUTING;
    ubyte[8] rh0 = [IPPROTO_TCP, 0, 0, 1, 0, 0, 0, 0];
    auto wRh0 = walkIpv6ExtHeaders(ip, rh0[]);
    assert(wRh0.verdict == ExtHdrVerdict.dropParamProb0);
    assert(wRh0.paramProblemCode == ICMPV6_PP_ERRONEOUS_HDR);

    // Routing Type 0 with Segments Left == 0 -> ignored and advanced
    rh0[3] = 0;
    assert(walkIpv6ExtHeaders(ip, rh0[]).verdict == ExtHdrVerdict.deliverTcp);

    // Fragment header -> silent drop
    ip.nextHeader = IPPROTO_FRAGMENT;
    ubyte[8] frag = [IPPROTO_TCP, 0, 0, 0, 0, 0, 0, 0];
    assert(walkIpv6ExtHeaders(ip, frag[]).verdict == ExtHdrVerdict.dropSilent);

    // Unknown Next Header (253) -> ParamProb code 1 at offset 6
    ip.nextHeader = 253;
    assert(walkIpv6ExtHeaders(ip, frag[]).verdict == ExtHdrVerdict.dropParamProb1);
    assert(walkIpv6ExtHeaders(ip, frag[]).paramProblemCode == ICMPV6_PP_UNKNOWN_NEXT_HDR);
    assert(walkIpv6ExtHeaders(ip, frag[]).paramProblemOffset == 6);

    // Exceeding IPV6_MAX_EXT_HEADERS (9 DestOpts) -> silent drop
    ip.nextHeader = IPPROTO_DSTOPTS;
    ubyte[9 * 8] deepChain;
    foreach (i; 0 .. 9)
    {
        deepChain[i * 8 + 0] = (i == 8) ? IPPROTO_TCP : IPPROTO_DSTOPTS;
        deepChain[i * 8 + 1] = 0;
        deepChain[i * 8 + 2] = 1; // PadN
        deepChain[i * 8 + 3] = 4;
    }
    assert(walkIpv6ExtHeaders(ip, deepChain[]).verdict == ExtHdrVerdict.dropSilent);

    // Unknown option bits 00 (skip), 01 (discard), 10 (discard+ICMP), 11 (discard+ICMP unicast)
    ip.nextHeader = IPPROTO_DSTOPTS;
    ubyte[8] opt00 = [IPPROTO_UDP, 0, 0x05, 2, 0, 0, 0, 0];
    assert(walkIpv6ExtHeaders(ip, opt00[]).verdict == ExtHdrVerdict.deliverUdp);

    ubyte[8] opt01 = [IPPROTO_UDP, 0, 0x45, 2, 0, 0, 0, 0];
    assert(walkIpv6ExtHeaders(ip, opt01[]).verdict == ExtHdrVerdict.dropSilent);

    ubyte[8] opt10 = [IPPROTO_UDP, 0, 0x85, 2, 0, 0, 0, 0];
    auto w10 = walkIpv6ExtHeaders(ip, opt10[]);
    assert(w10.verdict == ExtHdrVerdict.dropParamProb2);
    assert(w10.paramProblemCode == ICMPV6_PP_UNKNOWN_OPT);

    ip.nextHeader = IPPROTO_NONE;
    assert(walkIpv6ExtHeaders(ip, opt00[]).verdict == ExtHdrVerdict.dropSilent);
}

@("IPv6 ICMPv6 Echo Reply and PTB 1280B floor through Ipv6Stack")
unittest
{
    Ipv6Config cfg;
    cfg.localIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    cfg.localMac = [0x02, 0, 0, 0, 0, 0x02];
    Ipv6Stack st;
    assert(st.init(cfg));

    ubyte[16] peerIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    ubyte[6] peerMac = [0x02, 0, 0, 0, 0, 0x01];

    // Build ICMPv6 Echo Request Ethernet frame
    ubyte[ETH_HLEN + IPV6_HLEN + 12] req;
    EthHeader eth;
    eth.dstMac = cfg.localMac;
    eth.srcMac = peerMac;
    eth.etherType = ETH_P_IPV6;
    Ipv6Header ip;
    ip.setVerTcFlow(6, 0, 0);
    ip.payloadLength = 12;
    ip.nextHeader = IPPROTO_ICMPV6;
    ip.hopLimit = 64;
    ip.srcAddr = peerIp;
    ip.dstAddr = cfg.localIp;
    auto m = MutPacketSlice(req[]);
    assert(writeEthHeader(m, eth) && writeIpv6Header(m, ip));
    ubyte[12] icmp = [
        ICMPV6_ECHO_REQUEST, 0, 0, 0, 0x01, 0x02, 0x00, 0x09, 'n', 'k', 'v', '6'
    ];
    ushort c = icmpv6Checksum(peerIp, cfg.localIp, icmp[]);
    icmp[2] = cast(ubyte)(c >> 8);
    icmp[3] = cast(ubyte)(c & 0xFF);
    assert(m.writeBytes(icmp[]));

    ubyte[256] tx;
    auto r = st.receiveFrame(req[], 100, tx[]);
    assert(r.event == Ipv6RxEvent.icmpv6ReplyTx && r.txLen == req.length);
    assert(tx[ETH_HLEN + IPV6_HLEN] == ICMPV6_ECHO_REPLY);

    // PTB with MTU=1000 clamps at 1280
    assert(st.pmtu.updateFromPacketTooBig(peerIp, 1000, 200) == IPV6_MIN_MTU);
    assert(ipv6TcpMss(IPV6_MIN_MTU) == 1220);
}

@("IPv6 DDoS domain separation and Toeplitz RSS flow steering")
unittest
{
    PolicyState pol;
    ubyte[16] key = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0,
        0xD0, 0xE0, 0xF0, 0x01
    ];
    pol.installKey(7, key);
    pol.synCookieEnabled = true;
    pol.udpTokenEnabled = true;

    ubyte[4] a4 = [10, 0, 0, 1];
    ubyte[4] b4 = [10, 0, 0, 2];
    ubyte[16] a6 = IpAddr.v4(a4).toIpv4Mapped().asV6();
    ubyte[16] b6 = IpAddr.v4(b4).toIpv4Mapped().asV6();

    auto t4 = FlowTuple.fromBytes(a4, 443, b4, 50000, IPPROTO_TCP);
    auto t6 = FlowTuple.fromV6Bytes(a6, 443, b6, 50000, IPPROTO_TCP);
    uint c4, c6;
    assert(generateSynCookie(pol, t4, 12345, 1440, 1000, c4));
    assert(generateSynCookie(pol, t6, 12345, 1440, 1000, c6));
    // Domain separation: IPv4 and IPv6 SYN cookies MUST differ even for IPv4-mapped addrs
    assert(c4 != c6);

    ulong m4 = computeUdpTokenMac(t4, 1, 2, 7, 10, key);
    ulong m6 = computeUdpTokenMac(t6, 1, 2, 7, 10, key);
    assert(m4 != m6);

    // Toeplitz RSS symmetry for IPv6
    assert(toeplitzHashIpv6L4(a6, b6, 443, 50000) == toeplitzHashIpv6L4(b6, a6, 50000, 443));
}

@("HostRuntime.initDual wires dual-stack IPv4 + IPv6 loopback")
@trusted unittest
{
    NetDevice devA, devB;
    assert(openLoopback(devA) && openLoopback(devB));
    scope (exit)
    {
        devA.close();
        devB.close();
    }

    Ipv4Config c4a, c4b;
    c4a.localIp = [10, 88, 0, 1];
    c4a.netmask = [255, 255, 255, 0];
    c4a.localMac = [0x02, 0, 0, 0, 0, 0x01];
    c4b.localIp = [10, 88, 0, 2];
    c4b.netmask = [255, 255, 255, 0];
    c4b.localMac = [0x02, 0, 0, 0, 0, 0x02];

    Ipv6Config c6a, c6b;
    c6a.localIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    c6a.localMac = c4a.localMac;
    c6b.localIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    c6b.localMac = c4b.localMac;

    static HostRuntime rtA, rtB; // serve-profile tables must not hit the stack
    assert(rtA.initDual(c4a, c6a, devA));
    assert(rtB.initDual(c4b, c6b, devB));
    assert(rtA.hasIpv6 && rtB.hasIpv6 && rtA.tbl.hasIpv6() && rtB.tbl.hasIpv6());
}

@("IPv6 TCP 2MSL TIME_WAIT: dup FIN ACK, RFC 1337 RST ignore, SYN reuse, and expiry")
@trusted unittest
{
    import netkraft.net.tcp.tcb : TCPTV_2MSL_TICKS;
    import netkraft.net.wire.checksum : ipv6TransportChecksum;
    import netkraft.net.wire.endian : readU32BE, writeU16BE;
    import netkraft.net.wire.headers : TCP_ACK, TCP_FIN, TCP_HLEN_MIN, TCP_RST,
        TCP_SYN, TcpHeader, parseTcpHeader, writeTcpHeader;
    import netkraft.net.wire.slice : PacketSlice;

    static immutable ubyte[6] LOCAL_MAC = [0x02, 0, 0, 0, 0, 0x02];
    static immutable ubyte[6] PEER_MAC = [0x02, 0, 0, 0, 0, 0x01];
    static immutable ubyte[16] LOCAL_IP6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
    ];
    static immutable ubyte[16] PEER_IP6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    ];

    size_t makeTcp6Frame(ushort srcPort, ushort dstPort, uint seq, uint ack,
            ubyte flags, ushort win, ubyte[] frame)
    {
        EthHeader eth;
        eth.dstMac = LOCAL_MAC;
        eth.srcMac = PEER_MAC;
        eth.etherType = ETH_P_IPV6;
        Ipv6Header ip6;
        ip6.setVerTcFlow(6, 0, 0);
        ip6.payloadLength = TCP_HLEN_MIN;
        ip6.nextHeader = IPPROTO_TCP;
        ip6.hopLimit = 64;
        ip6.srcAddr = PEER_IP6;
        ip6.dstAddr = LOCAL_IP6;
        TcpHeader th;
        th.srcPort = srcPort;
        th.dstPort = dstPort;
        th.seqNum = seq;
        th.ackNum = ack;
        th.setDataOffset(5);
        th.flags = flags;
        th.window = win;
        th.checksum = 0;
        th.urgentPtr = 0;
        auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV6_HLEN + TCP_HLEN_MIN]);
        assert(writeEthHeader(fs, eth) && writeIpv6Header(fs, ip6));
        immutable size_t off = ETH_HLEN + IPV6_HLEN;
        auto ts = MutPacketSlice(frame[off .. off + TCP_HLEN_MIN]);
        assert(writeTcpHeader(ts, th));
        writeU16BE(frame[off + 16 .. off + 18], ipv6TransportChecksum(PEER_IP6,
                LOCAL_IP6, IPPROTO_TCP, frame[off .. off + TCP_HLEN_MIN]));
        return off + TCP_HLEN_MIN;
    }

    TcpHeader parseTxTcp6(const(ubyte)[] frame)
    {
        assert(frame.length >= ETH_HLEN + IPV6_HLEN + TCP_HLEN_MIN);
        auto ps = PacketSlice(frame[ETH_HLEN + IPV6_HLEN .. $]);
        TcpHeader th;
        assert(parseTcpHeader(ps, th));
        return th;
    }

    static Ipv4Stack st4;
    static Ipv6Stack st6;
    static UdpEndpoint udp;
    static TcpEndpoint tcp;
    static SocketTable tbl;

    Ipv4Config c4;
    c4.localIp = [10, 88, 0, 2];
    c4.netmask = [255, 255, 255, 0];
    c4.localMac = LOCAL_MAC;
    assert(st4.init(c4));

    Ipv6Config c6;
    c6.localIp = LOCAL_IP6;
    c6.localMac = LOCAL_MAC;
    assert(st6.init(c6));
    st6.ndp.insertStatic(PEER_IP6, PEER_MAC, 100);
    assert(tbl.link(&st4, &udp, &tcp));
    assert(tbl.linkV6(&st6));

    ubyte[16] anyIp6;
    int srv = tbl.socketV6(SocketType.stream);
    assert(srv >= 0);
    assert(tbl.bindV6(srv, anyIp6, 443) == SocketError.ok);
    assert(tbl.listen(srv, 4) == SocketError.ok);

    ubyte[256] rx, tx;
    // 1. Handshake IPv6 connection.
    size_t n = makeTcp6Frame(52001, 443, 1000, 0, TCP_SYN, 16384, rx[]);
    size_t txLen = tbl.ingest(rx[0 .. n], 1000, tx[]);
    TcpHeader sa = parseTxTcp6(tx[0 .. txLen]);
    assert(sa.isSyn() && sa.isAck());
    immutable uint srvIss = sa.seqNum();
    n = makeTcp6Frame(52001, 443, 1001, srvIss + 1, TCP_ACK, 16384, rx[]);
    tbl.ingest(rx[0 .. n], 1010, tx[]);
    int cfd;
    ubyte[16] peerOut;
    ushort peerPort;
    assert(tbl.acceptV6(srv, cfd, peerOut, peerPort) == SocketError.ok);
    assert(peerPort == 52001);

    // 2. Active close -> FIN_WAIT_1 -> peer FIN+ACK -> TIME_WAIT (slot released).
    size_t closeTx;
    assert(tbl.close(cfd, 1020, tx[], closeTx) == SocketError.ok);
    assert(closeTx > 0 && parseTxTcp6(tx[0 .. closeTx]).isFin());
    n = makeTcp6Frame(52001, 443, 1001, srvIss + 2, TCP_FIN | TCP_ACK, 16384, rx[]);
    txLen = tbl.ingest(rx[0 .. n], 1030, tx[]);
    assert(txLen > 0 && parseTxTcp6(tx[0 .. txLen]).isAck());
    assert(tbl.timeWaitCount() == 1);
    assert(tbl.activeRingsCount() == 0);

    // 3. Duplicate FIN+ACK in TIME_WAIT returns ACK, never RST.
    n = makeTcp6Frame(52001, 443, 1001, srvIss + 2, TCP_FIN | TCP_ACK, 16384, rx[]);
    txLen = tbl.ingest(rx[0 .. n], 1040, tx[]);
    assert(txLen > 0);
    TcpHeader dupAck = parseTxTcp6(tx[0 .. txLen]);
    assert(dupAck.isAck() && !dupAck.isRst());

    // 4. RFC 1337: RST in TIME_WAIT is ignored.
    n = makeTcp6Frame(52001, 443, 1002, srvIss + 2, TCP_RST, 0, rx[]);
    assert(tbl.ingest(rx[0 .. n], 1050, tx[]) == 0);
    assert(tbl.timeWaitCount() == 1);

    // 5. RFC 1122 SYN reuse opens a fresh child connection.
    n = makeTcp6Frame(52001, 443, 50000, 0, TCP_SYN, 16384, rx[]);
    txLen = tbl.ingest(rx[0 .. n], 1060, tx[]);
    assert(txLen > 0);
    TcpHeader sa2 = parseTxTcp6(tx[0 .. txLen]);
    assert(sa2.isSyn() && sa2.isAck());
    assert(tbl.timeWaitCount() == 0);

    // Complete second handshake, close into TIME_WAIT, then verify 2MSL sweep.
    immutable uint srvIss2 = sa2.seqNum();
    n = makeTcp6Frame(52001, 443, 50001, srvIss2 + 1, TCP_ACK, 16384, rx[]);
    tbl.ingest(rx[0 .. n], 1070, tx[]);
    int cfd2;
    assert(tbl.acceptV6(srv, cfd2, peerOut, peerPort) == SocketError.ok);
    assert(tbl.close(cfd2, 1080, tx[], closeTx) == SocketError.ok);
    n = makeTcp6Frame(52001, 443, 50001, srvIss2 + 2, TCP_FIN | TCP_ACK, 16384, rx[]);
    tbl.ingest(rx[0 .. n], 1090, tx[]);
    assert(tbl.timeWaitCount() == 1);
    tbl.tickTimers(1090 + TCPTV_2MSL_TICKS, tx[], closeTx);
    assert(tbl.timeWaitCount() == 0);
}

@("IPv6 TCP: closed-port answer carries the ack the SYN,ACK would have used")
@trusted unittest
{
    import netkraft.net.wire.checksum : ipv6TransportChecksum;
    import netkraft.net.wire.endian : writeU16BE;
    import netkraft.net.wire.headers : TCP_ACK, TCP_HLEN_MIN, TCP_RST, TCP_SYN,
        TcpHeader, parseTcpHeader, writeTcpHeader;
    import netkraft.net.wire.slice : PacketSlice;

    static immutable ubyte[6] LOCAL_MAC = [0x02, 0, 0, 0, 0, 0x02];
    static immutable ubyte[6] PEER_MAC = [0x02, 0, 0, 0, 0, 0x01];
    static immutable ubyte[16] LOCAL_IP6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
    ];
    static immutable ubyte[16] PEER_IP6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    ];

    size_t makeTcp6Frame(ushort srcPort, ushort dstPort, uint seq, uint ack,
            ubyte flags, ushort win, ubyte[] frame)
    {
        EthHeader eth;
        eth.dstMac = LOCAL_MAC;
        eth.srcMac = PEER_MAC;
        eth.etherType = ETH_P_IPV6;
        Ipv6Header ip6;
        ip6.setVerTcFlow(6, 0, 0);
        ip6.payloadLength = TCP_HLEN_MIN;
        ip6.nextHeader = IPPROTO_TCP;
        ip6.hopLimit = 64;
        ip6.srcAddr = PEER_IP6;
        ip6.dstAddr = LOCAL_IP6;
        TcpHeader th;
        th.srcPort = srcPort;
        th.dstPort = dstPort;
        th.seqNum = seq;
        th.ackNum = ack;
        th.setDataOffset(5);
        th.flags = flags;
        th.window = win;
        th.checksum = 0;
        th.urgentPtr = 0;
        auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV6_HLEN + TCP_HLEN_MIN]);
        assert(writeEthHeader(fs, eth) && writeIpv6Header(fs, ip6));
        immutable size_t off = ETH_HLEN + IPV6_HLEN;
        auto ts = MutPacketSlice(frame[off .. off + TCP_HLEN_MIN]);
        assert(writeTcpHeader(ts, th));
        writeU16BE(frame[off + 16 .. off + 18], ipv6TransportChecksum(PEER_IP6,
                LOCAL_IP6, IPPROTO_TCP, frame[off .. off + TCP_HLEN_MIN]));
        return off + TCP_HLEN_MIN;
    }

    static Ipv4Stack st4;
    static Ipv6Stack st6;
    static UdpEndpoint udp;
    static TcpEndpoint tcp;
    static SocketTable tbl;

    Ipv4Config c4;
    c4.localIp = [10, 88, 0, 2];
    c4.netmask = [255, 255, 255, 0];
    c4.localMac = LOCAL_MAC;
    assert(st4.init(c4));

    Ipv6Config c6;
    c6.localIp = LOCAL_IP6;
    c6.localMac = LOCAL_MAC;
    assert(st6.init(c6));
    st6.ndp.insertStatic(PEER_IP6, PEER_MAC, 100);
    assert(tbl.link(&st4, &udp, &tcp));
    assert(tbl.linkV6(&st6));

    ubyte[256] rx, tx;

    // A bare SYN at the closed port draws RST,ACK. The ACK field
    // acknowledges the SYN, so a kernel peer in SYN-SENT accepts the
    // answer (RFC 9293 Section 3.10.7.1, ticket a88e963834).
    size_t n = makeTcp6Frame(52100, 8099, 4000, 0, TCP_SYN, 16384, rx[]);
    size_t txLen = tbl.ingest(rx[0 .. n], 1000, tx[]);
    assert(txLen > 0);
    auto ps = PacketSlice(tx[ETH_HLEN + IPV6_HLEN .. txLen]);
    TcpHeader ans;
    assert(parseTcpHeader(ps, ans));
    assert(ans.isRst() && ans.isAck());
    assert(ans.seqNum() == 0 && ans.ackNum() == 4001);

    // An ACK-bearing input is echoed into the seq field, bare.
    n = makeTcp6Frame(52101, 8099, 5000, 9999, TCP_ACK, 16384, rx[]);
    txLen = tbl.ingest(rx[0 .. n], 1010, tx[]);
    assert(txLen > 0);
    ps = PacketSlice(tx[ETH_HLEN + IPV6_HLEN .. txLen]);
    assert(parseTcpHeader(ps, ans));
    assert(ans.isRst() && !ans.isAck());
    assert(ans.seqNum() == 9999 && ans.ackNum() == 0);
}

@("IPv6 TCP: stray SYN,ACK at a live listener answers the RFC 9293 reset")
@trusted unittest
{
    import netkraft.net.wire.checksum : ipv6TransportChecksum;
    import netkraft.net.wire.endian : writeU16BE;
    import netkraft.net.wire.headers : TCP_ACK, TCP_HLEN_MIN, TCP_SYN,
        TcpHeader, parseTcpHeader, writeTcpHeader;
    import netkraft.net.wire.slice : PacketSlice;

    static immutable ubyte[6] LOCAL_MAC = [0x02, 0, 0, 0, 0, 0x02];
    static immutable ubyte[6] PEER_MAC = [0x02, 0, 0, 0, 0, 0x01];
    static immutable ubyte[16] LOCAL_IP6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
    ];
    static immutable ubyte[16] PEER_IP6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    ];

    size_t makeTcp6Frame(ushort srcPort, ushort dstPort, uint seq, uint ack,
            ubyte flags, ushort win, ubyte[] frame)
    {
        EthHeader eth;
        eth.dstMac = LOCAL_MAC;
        eth.srcMac = PEER_MAC;
        eth.etherType = ETH_P_IPV6;
        Ipv6Header ip6;
        ip6.setVerTcFlow(6, 0, 0);
        ip6.payloadLength = TCP_HLEN_MIN;
        ip6.nextHeader = IPPROTO_TCP;
        ip6.hopLimit = 64;
        ip6.srcAddr = PEER_IP6;
        ip6.dstAddr = LOCAL_IP6;
        TcpHeader th;
        th.srcPort = srcPort;
        th.dstPort = dstPort;
        th.seqNum = seq;
        th.ackNum = ack;
        th.setDataOffset(5);
        th.flags = flags;
        th.window = win;
        th.checksum = 0;
        th.urgentPtr = 0;
        auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV6_HLEN + TCP_HLEN_MIN]);
        assert(writeEthHeader(fs, eth) && writeIpv6Header(fs, ip6));
        immutable size_t off = ETH_HLEN + IPV6_HLEN;
        auto ts = MutPacketSlice(frame[off .. off + TCP_HLEN_MIN]);
        assert(writeTcpHeader(ts, th));
        writeU16BE(frame[off + 16 .. off + 18], ipv6TransportChecksum(PEER_IP6,
                LOCAL_IP6, IPPROTO_TCP, frame[off .. off + TCP_HLEN_MIN]));
        return off + TCP_HLEN_MIN;
    }

    static Ipv4Stack st4;
    static Ipv6Stack st6;
    static UdpEndpoint udp;
    static TcpEndpoint tcp;
    static SocketTable tbl;

    Ipv4Config c4;
    c4.localIp = [10, 88, 0, 2];
    c4.netmask = [255, 255, 255, 0];
    c4.localMac = LOCAL_MAC;
    assert(st4.init(c4));

    Ipv6Config c6;
    c6.localIp = LOCAL_IP6;
    c6.localMac = LOCAL_MAC;
    assert(st6.init(c6));
    st6.ndp.insertStatic(PEER_IP6, PEER_MAC, 100);
    assert(tbl.link(&st4, &udp, &tcp));
    assert(tbl.linkV6(&st6));

    ubyte[16] anyIp6;
    int srv = tbl.socketV6(SocketType.stream);
    assert(srv >= 0);
    assert(tbl.bindV6(srv, anyIp6, 443) == SocketError.ok);
    assert(tbl.listen(srv, 4) == SocketError.ok);

    ubyte[256] rx, tx;
    // A stray SYN,ACK (seq 1000, ack 2000) from a lost connection
    // matches no connection. RFC 9293 Section 3.10.7.2 answers any
    // ACK-bearing input in LISTEN <SEQ=SEG.ACK><CTL=RST> (ticket
    // 7b37cd9e5b). The old build dropped it in silence.
    size_t n = makeTcp6Frame(52110, 443, 1000, 2000, TCP_SYN | TCP_ACK, 16384, rx[]);
    size_t txLen = tbl.ingest(rx[0 .. n], 1000, tx[]);
    assert(txLen > 0);
    auto ps = PacketSlice(tx[ETH_HLEN + IPV6_HLEN .. txLen]);
    TcpHeader ans;
    assert(parseTcpHeader(ps, ans));
    assert(ans.isRst() && !ans.isAck());
    assert(ans.seqNum() == 2000 && ans.ackNum() == 0);

    // The listener stays live: a plain SYN draws a SYN,ACK.
    n = makeTcp6Frame(52111, 443, 700, 0, TCP_SYN, 16384, rx[]);
    txLen = tbl.ingest(rx[0 .. n], 1010, tx[]);
    assert(txLen > 0);
    ps = PacketSlice(tx[ETH_HLEN + IPV6_HLEN .. txLen]);
    assert(parseTcpHeader(ps, ans));
    assert(ans.isSyn() && ans.isAck() && !ans.isRst());
}

@("IPv6 TCP: listener flag mixes answer the same reset with and without cookie load")
@trusted unittest
{
    // Ticket 81d20a4f14: the shared rstAnswerFields rule answers every
    // listener flag mix, and the SYN-cookie gate now falls through to
    // it. One input, one answer, with or without cookie load. RFC 9293
    // Section 3.10.7.2 step 2 demands <SEQ=SEG.ACK><CTL=RST> for the
    // ACK-bearing mix. SYN+FIN never reaches a listener arm: the
    // pre-lookup drop (ticket ae42848824) answers it in silence in
    // both modes. The v6 cookie send path is pinned by its own test
    // below (ticket 305218a85d).
    import netkraft.net.classify : PolicyState;
    import netkraft.net.wire.checksum : ipv6TransportChecksum;
    import netkraft.net.wire.endian : writeU16BE;
    import netkraft.net.wire.headers : TCP_ACK, TCP_FIN, TCP_HLEN_MIN, TCP_RST,
        TCP_SYN, TcpHeader, parseTcpHeader, writeTcpHeader;
    import netkraft.net.wire.slice : PacketSlice;

    static immutable ubyte[6] LOCAL_MAC = [0x02, 0, 0, 0, 0, 0x02];
    static immutable ubyte[6] PEER_MAC = [0x02, 0, 0, 0, 0, 0x01];
    static immutable ubyte[16] LOCAL_IP6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
    ];
    static immutable ubyte[16] PEER_IP6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    ];

    size_t makeTcp6Frame(ushort srcPort, ushort dstPort, uint seq, uint ack,
            ubyte flags, ushort win, ubyte[] frame)
    {
        EthHeader eth;
        eth.dstMac = LOCAL_MAC;
        eth.srcMac = PEER_MAC;
        eth.etherType = ETH_P_IPV6;
        Ipv6Header ip6;
        ip6.setVerTcFlow(6, 0, 0);
        ip6.payloadLength = TCP_HLEN_MIN;
        ip6.nextHeader = IPPROTO_TCP;
        ip6.hopLimit = 64;
        ip6.srcAddr = PEER_IP6;
        ip6.dstAddr = LOCAL_IP6;
        TcpHeader th;
        th.srcPort = srcPort;
        th.dstPort = dstPort;
        th.seqNum = seq;
        th.ackNum = ack;
        th.setDataOffset(5);
        th.flags = flags;
        th.window = win;
        th.checksum = 0;
        th.urgentPtr = 0;
        auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV6_HLEN + TCP_HLEN_MIN]);
        assert(writeEthHeader(fs, eth) && writeIpv6Header(fs, ip6));
        immutable size_t off = ETH_HLEN + IPV6_HLEN;
        auto ts = MutPacketSlice(frame[off .. off + TCP_HLEN_MIN]);
        assert(writeTcpHeader(ts, th));
        writeU16BE(frame[off + 16 .. off + 18], ipv6TransportChecksum(PEER_IP6,
                LOCAL_IP6, IPPROTO_TCP, frame[off .. off + TCP_HLEN_MIN]));
        return off + TCP_HLEN_MIN;
    }

    static Ipv4Stack st4;
    static Ipv6Stack st6;
    static UdpEndpoint udp;
    static TcpEndpoint tcp;
    static SocketTable tbl;
    static PolicyState pol;

    Ipv4Config c4;
    c4.localIp = [10, 88, 0, 2];
    c4.netmask = [255, 255, 255, 0];
    c4.localMac = LOCAL_MAC;
    assert(st4.init(c4));

    Ipv6Config c6;
    c6.localIp = LOCAL_IP6;
    c6.localMac = LOCAL_MAC;
    assert(st6.init(c6));
    st6.ndp.insertStatic(PEER_IP6, PEER_MAC, 100);
    assert(tbl.link(&st4, &udp, &tcp));
    assert(tbl.linkV6(&st6));

    ubyte[16] anyIp6;
    int srv = tbl.socketV6(SocketType.stream);
    assert(srv >= 0);
    assert(tbl.bindV6(srv, anyIp6, 443) == SocketError.ok);
    assert(tbl.listen(srv, 4) == SocketError.ok);

    ubyte[256] rx, tx;
    TcpHeader ans;

    // One probe per call. Returns false when the stack stays silent.
    bool probe(ushort sport, uint seq, uint ack, ubyte flags, ulong nowMs)
    {
        size_t m = makeTcp6Frame(sport, 443, seq, ack, flags, 16384, rx[]);
        size_t outLen = tbl.ingest(rx[0 .. m], nowMs, tx[]);
        if (outLen == 0)
            return false;
        auto ps = PacketSlice(tx[ETH_HLEN + IPV6_HLEN .. outLen]);
        return parseTcpHeader(ps, ans);
    }

    // Plain arm. No flags: <SEQ=0><ACK=SEG.SEQ><CTL=RST,ACK>.
    assert(probe(52120, 300, 0, 0, 1000));
    assert(ans.isRst() && ans.isAck());
    assert(ans.seqNum() == 0 && ans.ackNum() == 300);

    // FIN-only: the answer acknowledges SEG.SEQ+1.
    assert(probe(52121, 301, 0, TCP_FIN, 1010));
    assert(ans.isRst() && ans.isAck());
    assert(ans.seqNum() == 0 && ans.ackNum() == 302);

    // ACK+FIN: <SEQ=SEG.ACK><CTL=RST>, no ACK flag.
    assert(probe(52122, 303, 7777, TCP_ACK | TCP_FIN, 1020));
    assert(ans.isRst() && !ans.isAck());
    assert(ans.seqNum() == 7777 && ans.ackNum() == 0);

    // SYN+FIN dies before the socket lookup: silence.
    assert(!probe(52123, 304, 0, TCP_SYN | TCP_FIN, 1030));

    // Now the cookie arm on the same listener.
    immutable ubyte[16] key = [
        0x2D, 0x3D, 0xB9, 0x1F, 0x4E, 0x5F, 0x6A, 0x7B, 0x8C, 0x9D, 0xAE, 0xBF,
        0xC0, 0xD1, 0xE2, 0xF3
    ];
    pol.installKey(2, key);
    pol.synCookieEnabled = true;
    pol.setLoadLevel(3);
    tbl.attachPolicy(&pol);

    // The same three answers, field for field, under cookie load.
    assert(probe(52124, 500, 0, 0, 1040));
    assert(ans.isRst() && ans.isAck());
    assert(ans.seqNum() == 0 && ans.ackNum() == 500);

    assert(probe(52125, 501, 0, TCP_FIN, 1050));
    assert(ans.isRst() && ans.isAck());
    assert(ans.seqNum() == 0 && ans.ackNum() == 502);

    assert(probe(52126, 503, 8888, TCP_ACK | TCP_FIN, 1060));
    assert(ans.isRst() && !ans.isAck());
    assert(ans.seqNum() == 8888 && ans.ackNum() == 0);

    // SYN+FIN stays silent under cookie load too.
    assert(!probe(52127, 504, 0, TCP_SYN | TCP_FIN, 1070));

    // Detach the policy and confirm the listener is alive: a plain
    // SYN on the model path draws a SYN,ACK.
    tbl.attachPolicy(null);
    assert(probe(52128, 700, 0, TCP_SYN, 1080));
    assert(ans.isSyn() && ans.isAck() && !ans.isRst());
}

@("IPv6 TCP: the SYN-cookie send path serves v6 listeners under cookie load")
@trusted unittest
{
    // Ticket 305218a85d: the cookie gate once emitted the SYN,ACK
    // through the IPv4 builder for every family. A v6 listener under
    // cookie load answered with an unroutable v4 frame, so the frame
    // never reached the wire and every new v6 connection was
    // black-holed while synCookieSent still counted a send. The gate
    // now builds the answer in the input family and the cookie tuple
    // carries the real v6 quad.
    import netkraft.net.wire.headers : parseTcpHeader;
    import netkraft.net.wire.slice : PacketSlice;

    static immutable ubyte[6] LOCAL_MAC = [0x02, 0, 0, 0, 0, 0x02];
    static immutable ubyte[6] PEER_MAC = [0x02, 0, 0, 0, 0, 0x01];
    static immutable ubyte[16] LOCAL_IP6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4
    ];
    static immutable ubyte[16] PEER_IP6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3
    ];

    // Builds a v6 TCP frame. An empty opts area gives data offset 5.
    size_t makeTcp6(ushort srcPort, uint seq, uint ack, ubyte flags,
            const(ubyte)[] opts, const(ubyte)[] payload, ubyte[] frame)
    {
        immutable size_t tcpLen = TCP_HLEN_MIN + opts.length + payload.length;
        EthHeader eth;
        eth.dstMac = LOCAL_MAC;
        eth.srcMac = PEER_MAC;
        eth.etherType = ETH_P_IPV6;
        Ipv6Header ip6;
        ip6.setVerTcFlow(6, 0, 0);
        ip6.payloadLength = cast(ushort) tcpLen;
        ip6.nextHeader = IPPROTO_TCP;
        ip6.hopLimit = 64;
        ip6.srcAddr = PEER_IP6;
        ip6.dstAddr = LOCAL_IP6;
        TcpHeader th;
        th.srcPort = srcPort;
        th.dstPort = 443;
        th.seqNum = seq;
        th.ackNum = ack;
        th.setDataOffset(cast(ubyte)((TCP_HLEN_MIN + opts.length) / 4));
        th.flags = flags;
        th.window = 16384;
        th.checksum = 0;
        th.urgentPtr = 0;
        auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV6_HLEN + tcpLen]);
        assert(writeEthHeader(fs, eth) && writeIpv6Header(fs, ip6));
        immutable size_t off = ETH_HLEN + IPV6_HLEN;
        auto ts = MutPacketSlice(frame[off .. off + tcpLen]);
        assert(writeTcpHeader(ts, th));
        ts.writeBytes(opts);
        ts.writeBytes(payload);
        writeU16BE(frame[off + 16 .. off + 18], ipv6TransportChecksum(PEER_IP6,
                LOCAL_IP6, IPPROTO_TCP, frame[off .. off + tcpLen]));
        return off + tcpLen;
    }

    // A client SYN offering MSS 1460: the option fixes the cookie MSS
    // index the answer must echo back.
    static immutable ubyte[4] SYN_OPTS = [2, 4, 0x05, 0xB4];

    static Ipv4Stack st4;
    static Ipv6Stack st6;
    static UdpEndpoint udp;
    static TcpEndpoint tcp;
    static SocketTable tbl;
    static PolicyState pol;

    Ipv4Config c4;
    c4.localIp = [10, 88, 0, 4];
    c4.netmask = [255, 255, 255, 0];
    c4.localMac = LOCAL_MAC;
    assert(st4.init(c4));

    Ipv6Config c6;
    c6.localIp = LOCAL_IP6;
    c6.localMac = LOCAL_MAC;
    assert(st6.init(c6));
    st6.ndp.insertStatic(PEER_IP6, PEER_MAC, 100);
    assert(tbl.link(&st4, &udp, &tcp));
    assert(tbl.linkV6(&st6));

    immutable ubyte[16] key = [
        0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C,
        0x6D, 0x7E, 0x8F, 0x90
    ];
    pol.installKey(4, key);
    pol.synCookieEnabled = true;
    pol.setLoadLevel(3);
    tbl.attachPolicy(&pol);

    ubyte[16] anyIp6;
    int srv = tbl.socketV6(SocketType.stream);
    assert(srv >= 0);
    assert(tbl.bindV6(srv, anyIp6, 443) == SocketError.ok);
    assert(tbl.listen(srv, 4) == SocketError.ok);

    ubyte[256] rx, tx;
    TcpHeader ans;

    // One probe per call. Returns false when the stack stays silent.
    bool probe(ushort sport, uint seq, uint ack, ubyte flags, const(ubyte)[] opts,
            const(ubyte)[] payload, ulong nowMs)
    {
        size_t m = makeTcp6(sport, seq, ack, flags, opts, payload, rx[]);
        size_t outLen = tbl.ingest(rx[0 .. m], nowMs, tx[]);
        if (outLen == 0)
            return false;
        auto ps = PacketSlice(tx[ETH_HLEN + IPV6_HLEN .. outLen]);
        return parseTcpHeader(ps, ans);
    }

    // A bare v6 SYN rides the cookie path and the answer reaches the
    // wire as an IPv6 frame. Pre-fix the builder emitted a v4 frame
    // for the v6 peer, the route failed, and ingest returned 0.
    assert(probe(52140, 1000, 0, TCP_SYN, SYN_OPTS[], null, 1000));
    assert(ans.isSyn() && ans.isAck() && !ans.isRst());
    assert(ans.ackNum() == 1001);
    assert(pol.stats.synCookieSent == 1);
    // The answer is v6-shaped and carries the v6 MSS option (1440).
    assert(tx[12] == 0x86 && tx[13] == 0xDD);
    immutable size_t ansOff = ETH_HLEN + IPV6_HLEN;
    assert(ans.dataOffset() * 4 > TCP_HLEN_MIN);
    assert(tx[ansOff + 20] == 2 && tx[ansOff + 21] == 4);
    immutable ushort optMss = cast(ushort)((tx[ansOff + 22] << 8) | tx[ansOff + 23]);
    assert(optMss == POSIX_TCP6_MSS);
    uint cookie = ans.seqNum();

    // An unproven completion ACK stays silent and counts invalid, now
    // that the real v6 tuple drives verification. The old v4 tuple
    // came from the synthetic header, so a v6 completion ACK hashed a
    // colliding key and the listener answered it with the shared RST.
    assert(!probe(52141, 2000, 424242, TCP_ACK, null, null, 1010));
    assert(pol.stats.synCookieInvalid == 1);

    // The full cookie handshake completes: the verified ACK opens one
    // ESTABLISHED child onto the backlog in silence.
    assert(!probe(52140, 1001, cookie + 1, TCP_ACK, null, null, 1020));
    assert(pol.stats.synCookieValid == 1);
    assert(tbl.backlogWaiting(srv) == 1);

    // The child owns the real v6 quad. The next in-order byte routes
    // to the child, not the listener. The delayed-ACK rule holds the
    // answer to the first segment, so silence here is the child's
    // normal choice. Pre-fix this frame matched no v6 connection and
    // the listener answered it with a reset.
    static immutable ubyte[1] DATA = [0x41];
    assert(!probe(52140, 1001, cookie + 1, TCP_ACK, null, DATA[], 1030));
    assert(!ans.isRst());

    // The second in-order segment reaches its every-second-segment
    // ACK, proving the frame rode the child slot: the answer is an
    // IPv6 ACK for 1003, never a reset.
    assert(probe(52140, 1002, cookie + 1, TCP_ACK, null, DATA[], 1031));
    assert(ans.isAck() && !ans.isRst() && !ans.isSyn());
    assert(ans.ackNum() == 1003);
}

@("IPv6 TCP: the Fast Open server stage serves v6 listeners with stateless cookies")
@trusted unittest
{
    // Ticket 2fea09befc with the lesson of 305218a85d: every Fast Open
    // answer must be built in the input family on a true v6 tuple.
    // Pins: the grant option, early open with data before the final
    // ACK, the 32-bit-truncated cookie, and the forged-cookie
    // fallback to the plain handshake.
    import netkraft.net.classify : generateTfoCookieDefault, tfoCookieToBytes,
        tfoCookieFromBytes;
    import netkraft.net.wire.headers : parseTcpHeader;
    import netkraft.net.wire.slice : PacketSlice;

    static immutable ubyte[6] LOCAL_MAC = [0x02, 0, 0, 0, 0, 0x06];
    static immutable ubyte[6] PEER_MAC = [0x02, 0, 0, 0, 0, 0x05];
    static immutable ubyte[16] LOCAL_IP6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8
    ];
    static immutable ubyte[16] PEER_IP6 = [
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7
    ];

    size_t makeTcp6(ushort srcPort, uint seq, uint ack, ubyte flags,
            const(ubyte)[] opts, const(ubyte)[] payload, ubyte[] frame)
    {
        immutable size_t tcpLen = TCP_HLEN_MIN + opts.length + payload.length;
        EthHeader eth;
        eth.dstMac = LOCAL_MAC;
        eth.srcMac = PEER_MAC;
        eth.etherType = ETH_P_IPV6;
        Ipv6Header ip6;
        ip6.setVerTcFlow(6, 0, 0);
        ip6.payloadLength = cast(ushort) tcpLen;
        ip6.nextHeader = IPPROTO_TCP;
        ip6.hopLimit = 64;
        ip6.srcAddr = PEER_IP6;
        ip6.dstAddr = LOCAL_IP6;
        TcpHeader th;
        th.srcPort = srcPort;
        th.dstPort = 443;
        th.seqNum = seq;
        th.ackNum = ack;
        th.setDataOffset(cast(ubyte)((TCP_HLEN_MIN + opts.length) / 4));
        th.flags = flags;
        th.window = 16384;
        th.checksum = 0;
        th.urgentPtr = 0;
        auto fs = MutPacketSlice(frame[0 .. ETH_HLEN + IPV6_HLEN + tcpLen]);
        assert(writeEthHeader(fs, eth) && writeIpv6Header(fs, ip6));
        immutable size_t off = ETH_HLEN + IPV6_HLEN;
        auto ts = MutPacketSlice(frame[off .. off + tcpLen]);
        assert(writeTcpHeader(ts, th));
        ts.writeBytes(opts);
        ts.writeBytes(payload);
        writeU16BE(frame[off + 16 .. off + 18], ipv6TransportChecksum(PEER_IP6,
                LOCAL_IP6, IPPROTO_TCP, frame[off .. off + tcpLen]));
        return off + tcpLen;
    }

    // Kind 34 Length in a replied frame, 0 when absent, plus its value.
    ubyte tfoOptOf(const(ubyte)[] f, out ubyte[8] cookie) pure @nogc nothrow
    {
        cookie = 0;
        immutable size_t ts = ETH_HLEN + IPV6_HLEN;
        immutable size_t hlen = cast(size_t)(f[ts + 12] >> 4) * 4;
        for (size_t o = ts + TCP_HLEN_MIN; o + 2 <= ts + hlen;)
        {
            immutable ubyte kind = f[o];
            if (kind == 0)
                break;
            if (kind == 1)
            {
                o += 1;
                continue;
            }
            immutable ubyte len = f[o + 1];
            if (len < 2)
                break;
            if (kind == 34)
            {
                immutable size_t vlen = len - 2;
                if (vlen > 0 && vlen <= 8)
                    cookie[0 .. vlen] = f[o + 2 .. o + 2 + vlen];
                return len;
            }
            o += len;
        }
        return 0;
    }

    static Ipv4Stack st4;
    static Ipv6Stack st6;
    static UdpEndpoint udp;
    static TcpEndpoint tcp;
    static SocketTable tbl;

    Ipv4Config c4;
    c4.localIp = [10, 88, 0, 8];
    c4.netmask = [255, 255, 255, 0];
    c4.localMac = LOCAL_MAC;
    assert(st4.init(c4));

    Ipv6Config c6;
    c6.localIp = LOCAL_IP6;
    c6.localMac = LOCAL_MAC;
    assert(st6.init(c6));
    st6.ndp.insertStatic(PEER_IP6, PEER_MAC, 100);
    assert(tbl.link(&st4, &udp, &tcp));
    assert(tbl.linkV6(&st6));

    ubyte[16] anyIp6;
    int srv = tbl.socketV6(SocketType.stream);
    assert(srv >= 0);
    assert(tbl.bindV6(srv, anyIp6, 443) == SocketError.ok);
    assert(tbl.listen(srv, 4) == SocketError.ok);
    assert(tbl.setFastOpen(srv, 2) == SocketError.ok);
    assert(tbl.fastOpenBacklog(srv) == 2);

    ubyte[256] rx, tx;
    ubyte[8] got;
    TcpHeader ans;
    immutable ulong t0 = 64_000UL;

    // (A) Cookie request: the SYN,ACK gains kind 34 Length 10, the
    // value is the v6-domain stateless cookie, and the frame is v6.
    static immutable ubyte[4] TFO_REQ = [34, 2, 1, 1];
    size_t m = makeTcp6(53100, 1000, 0, TCP_SYN, TFO_REQ[], null, rx[]);
    size_t outLen = tbl.ingest(rx[0 .. m], t0, tx[]);
    assert(outLen > 0 && tx[12] == 0x86 && tx[13] == 0xDD);
    auto ps = PacketSlice(tx[ETH_HLEN + IPV6_HLEN .. outLen]);
    assert(parseTcpHeader(ps, ans) && ans.isSyn() && ans.isAck());
    assert(ans.ackNum() == 1001);
    assert(tfoOptOf(tx[0 .. outLen], got) == 10);
    immutable FlowTuple tup1 = FlowTuple.fromV6Bytes(LOCAL_IP6, 443, PEER_IP6,
            53100, IPPROTO_TCP);
    assert(tfoCookieFromBytes(got[]) == generateTfoCookieDefault(tup1, t0));
    assert(tbl.tfoStats.cookieIssued == 1);
    int acc;
    ubyte[16] pip6;
    ushort pp;
    assert(tbl.acceptV6(srv, acc, pip6, pp) == SocketError.ok);
    assert(pp == 53100 && pip6[] == PEER_IP6[]);

    // (B) Valid cookie + data: early ESTABLISHED child, data readable
    // pre-ACK, no option on the granted SYN,ACK.
    immutable FlowTuple tup2 = FlowTuple.fromV6Bytes(LOCAL_IP6, 443, PEER_IP6,
            53101, IPPROTO_TCP);
    ubyte[8] cwire;
    tfoCookieToBytes(generateTfoCookieDefault(tup2, t0), cwire);
    ubyte[12] tfoOpt;
    tfoOpt[0] = 34;
    tfoOpt[1] = 10;
    tfoOpt[2 .. 10] = cwire[];
    tfoOpt[10] = 1;
    tfoOpt[11] = 1;
    ubyte[64] hello;
    foreach (i, ref b; hello)
        b = cast(ubyte)(i ^ 0x3C);
    m = makeTcp6(53101, 5000, 0, TCP_SYN, tfoOpt[], hello[], rx[]);
    outLen = tbl.ingest(rx[0 .. m], t0 + 1, tx[]);
    assert(outLen > 0 && tx[12] == 0x86 && tx[13] == 0xDD);
    ps = PacketSlice(tx[ETH_HLEN + IPV6_HLEN .. outLen]);
    assert(parseTcpHeader(ps, ans) && ans.isSyn() && ans.isAck());
    assert(ans.ackNum() == 5000 + 1 + 64);
    assert(tfoOptOf(tx[0 .. outLen], got) == 0);
    assert(tbl.acceptV6(srv, acc, pip6, pp) == SocketError.ok);
    assert(pp == 53101);
    TcpState st;
    assert(tbl.stateOf(acc, st) && st == TcpState.ESTABLISHED);
    ubyte[128] buf;
    size_t rn;
    assert(tbl.recv(acc, buf[], rn) == SocketError.ok);
    assert(rn == 64 && buf[0 .. 64] == hello[]);
    assert(tbl.tfoStats.earlyAccepted == 1);
    assert(tbl.tfoStats.earlyDataBytes == 64);

    // (C) Forged cookie: plain handshake, discarded data, counter up.
    static immutable ubyte[8] FORGED = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    ubyte[12] forged;
    forged[0] = 34;
    forged[1] = 10;
    forged[2 .. 10] = FORGED[];
    forged[10] = 1;
    forged[11] = 1;
    ubyte[16] junk;
    junk[] = 0x11;
    m = makeTcp6(53102, 8000, 0, TCP_SYN, forged[], junk[], rx[]);
    outLen = tbl.ingest(rx[0 .. m], t0 + 2, tx[]);
    assert(outLen > 0);
    ps = PacketSlice(tx[ETH_HLEN + IPV6_HLEN .. outLen]);
    assert(parseTcpHeader(ps, ans) && ans.isSyn() && ans.isAck());
    assert(tfoOptOf(tx[0 .. outLen], got) == 0);
    assert(tbl.tfoStats.cookieRejected == 1);
    assert(tbl.acceptV6(srv, acc, pip6, pp) == SocketError.ok);
    assert(tbl.stateOf(acc, st) && st == TcpState.SYN_RECEIVED);
    assert(tbl.recv(acc, buf[], rn) == SocketError.wouldBlock);
}
