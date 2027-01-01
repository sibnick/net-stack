/// IPv6 packet dispatch, encapsulation, and Layer 2/3 stack integration
/// (`Ticket d206f61bbb`). Mirrors `netkraft.net.ipv4.dispatch`.
module netkraft.net.ipv6.dispatch;

import netkraft.net.ipv6.addr : IPV6_ALL_NODES_MCAST, Ipv6AddrTable;
import netkraft.net.ipv6.icmpv6 : ICMPV6_CODE_PORT_UNREACH, Icmpv6Action,
    Icmpv6ProcessResult, buildIcmpv6Error, isIcmpv6ErrorType, processIcmpv6Packet;
import netkraft.net.ipv6.ndp : NdpCache, buildNdpNaFrame, buildNdpNsFrame;
import netkraft.net.ipv6.pmtu : IPV6_DEFAULT_ETHER_MTU, Ipv6PmtuCache;
import netkraft.net.ipv6.route : Ipv6RoutingTable, isMulticastIp6, isZeroIp6;
import netkraft.net.wire.addr : IpAddr;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IPV6, EthHeader, IPPROTO_TCP,
    parseEthHeader, writeEthHeader;
import netkraft.net.wire.ipv6 : ExtHdrVerdict, ICMPV6_DEST_UNREACH,
    ICMPV6_PARAM_PROBLEM, ICMPV6_REDIRECT, IPPROTO_DSTOPTS, IPPROTO_HOPOPTS,
    IPPROTO_ICMPV6, IPPROTO_ROUTING, IPV6_HLEN, IPV6_MAX_EXT_HEADERS,
    IPV6_MIN_MTU, Ipv6Header, NDP_OPT_SRC_LLADDR, NDP_OPT_TGT_LLADDR,
    NdpNeighborMsg, NdpOptionView, parseIpv6Header, parseNdpNeighborMsg,
    parseNextNdpOption, walkIpv6ExtHeaders, writeIpv6Header;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;

@safe @nogc nothrow:

/// Static interface configuration for an IPv6 stack instance.
struct Ipv6Config
{
    ubyte[16] localIp;
    ubyte prefixLen = 64;
    ubyte[16] gateway;
    ubyte[6] localMac;
    ushort mtu = IPV6_DEFAULT_ETHER_MTU;
    ubyte defaultHopLimit = 64;
    /// Skip DAD on initial static assignment (true for deterministic host/loopback tests).
    bool skipDad = true;
    bool txChecksumOffload;
    bool txSegmentOffload;
}

/// Outcome event from receiving an Ethernet IPv6 frame.
enum Ipv6RxEvent : ubyte
{
    dropped = 0,
    ndpProcessed = 1,
    ndpReplyTx = 2,
    icmpv6ReplyTx = 3,
    icmpv6ErrorTx = 4,
    icmpv6ErrorRecv = 5,
    pmtuUpdated = 6,
    deliverTcp = 7,
    deliverUdp = 8,
}

/// Result returned by `Ipv6Stack.receiveFrame`.
struct Ipv6DispatchResult
{
    Ipv6RxEvent event;
    Ipv6Header ipHdr;
    Icmpv6ProcessResult icmpResult;
    const(ubyte)[] payload;
    size_t txLen;
    bool hwCsumValid;
}

/// Layer 2/3 IPv6 stack combining address/DAD table, Lem-synthesized NDP,
/// 128-bit LPM routing, ICMPv6, and RFC 8201 PMTU discovery.
struct Ipv6Stack
{
@safe @nogc nothrow:
    Ipv6Config config;
    Ipv6AddrTable addrs;
    NdpCache ndp;
    Ipv6RoutingTable routes;
    Ipv6PmtuCache pmtu;
    /// Off-path PMTU quote verifier installed by the socket layer in
    /// SocketTableT.linkV6. It takes the quoted 4-tuple plus the quoted
    /// TCP sequence number and returns true only when a live TCP
    /// connection matches and the sequence sits in [SND.UNA, SND.NXT)
    /// (RFC 5927 section 4.1). [Ticket 3610db37d5]
    /// A null verifier keeps the legacy address-only gate for bare
    /// net-layer use with no connection table.
    bool delegate(const ref ubyte[16] localIp, ushort localPort,
            const ref ubyte[16] peerIp, ushort peerPort, uint seq)
        @safe @nogc nothrow pmtuQuoteValidator;
    private bool pendingInitialDad;
    private ubyte[16] initialDadTarget;
    private ulong icmpErrWindowMs;
    private uint icmpErrCount;
    private ulong icmpEchoWindowMs;
    private uint icmpEchoCount;

    private bool allowIcmpv6Error(ulong nowMs) pure
    {
        if (nowMs >= icmpErrWindowMs + 1000UL || nowMs < icmpErrWindowMs)
        {
            icmpErrWindowMs = nowMs;
            icmpErrCount = 0;
        }
        if (icmpErrCount >= 100)
            return false;
        icmpErrCount++;
        return true;
    }

    /// Echo reply budget: 100 replies per second in one window per
    /// stack instance. A request over budget is dropped in silence.
    /// This budget is separate from the generated-error budget above.
    /// RFC 4443 section 2.5 asks nodes to rate-limit ICMPv6 replies.
    /// [Ticket 3294993c24]
    private bool allowIcmpv6Echo(ulong nowMs) pure
    {
        if (nowMs >= icmpEchoWindowMs + 1000UL || nowMs < icmpEchoWindowMs)
        {
            icmpEchoWindowMs = nowMs;
            icmpEchoCount = 0;
        }
        if (icmpEchoCount >= 100)
            return false;
        icmpEchoCount++;
        return true;
    }

    /// Passively learns an on-link neighbor MAC from an inbound unicast packet
    /// when absent. Safe for Linux AF_XDP coexistence where NDP stays XDP_PASS.
    private void learnOnLinkNeighbor(const ref EthHeader ethHdr, const ref Ipv6Header ipHdr, ulong nowMs) pure
    {
        static immutable ubyte[6] zeroMac = [0, 0, 0, 0, 0, 0];
        if (isZeroIp6(ipHdr.srcAddr) || isMulticastIp6(ipHdr.srcAddr))
            return;
        if (ethHdr.srcMac == zeroMac || (ethHdr.srcMac[0] & 0x01) != 0)
            return;
        if (ndp.hasEntry(ipHdr.srcAddr))
            return;
        auto rt = routes.lookup(ipHdr.srcAddr);
        if (rt.found && rt.nextHop == ipHdr.srcAddr)
            ndp.insertStatic(ipHdr.srcAddr, ethHdr.srcMac, nowMs);
    }

    /// Initializes the IPv6 stack, assigns link-local and configured addresses,
    /// and installs connected and default routes.
    bool init(const ref Ipv6Config cfg, ulong nowMs = 0) pure
    {
        config = cfg;
        if (config.mtu < IPV6_MIN_MTU)
            config.mtu = IPV6_DEFAULT_ETHER_MTU;
        if (config.defaultHopLimit == 0)
            config.defaultHopLimit = 64;
        if (config.prefixLen == 0)
            config.prefixLen = 64;
        pmtu.defaultMtu = config.mtu;
        pendingInitialDad = false;

        bool needDadNs = false;
        if (!addrs.assignLinkLocal(cfg.localMac, nowMs, cfg.skipDad, needDadNs))
            return false;
        if (needDadNs)
        {
            import netkraft.net.wire.addr : linkLocalFromMac;
            pendingInitialDad = true;
            initialDadTarget = linkLocalFromMac(cfg.localMac).asV6();
        }

        if (!isZeroIp6(cfg.localIp))
        {
            bool needGuaDad = false;
            if (!addrs.assign(cfg.localIp, config.prefixLen, nowMs, cfg.skipDad, needGuaDad))
                return false;
            if (needGuaDad && !pendingInitialDad)
            {
                pendingInitialDad = true;
                initialDadTarget = cfg.localIp;
            }
            static immutable ubyte[16] zeroIp;
            if (!routes.addRoute(cfg.localIp, config.prefixLen, zeroIp, 10, config.mtu))
                return false;
        }
        if (!isZeroIp6(cfg.gateway))
        {
            static immutable ubyte[16] zeroIp;
            if (!routes.addRoute(zeroIp, 0, cfg.gateway, 100, config.mtu))
                return false;
        }
        return true;
    }

    /// Processes a received Ethernet frame carrying `ETH_P_IPV6`.
    Ipv6DispatchResult receiveFrame(const(ubyte)[] rxFrame, ulong nowMs,
            ubyte[] txFrameBuf, const bool hwCsumValid = false)
    {
        Ipv6DispatchResult res;
        auto frameSlice = PacketSlice(rxFrame);
        EthHeader ethHdr;
        if (!parseEthHeader(frameSlice, ethHdr))
            return res;
        if (ethHdr.etherType() != ETH_P_IPV6)
            return res;

        const(ubyte)[] ipBytes = frameSlice.data();
        auto ipSlice = PacketSlice(ipBytes);
        Ipv6Header ipHdr;
        if (!parseIpv6Header(ipSlice, ipHdr) || !ipHdr.isValid())
            return res;
        if (isMulticastIp6(ipHdr.srcAddr))
            return res;

        immutable size_t payLen = ipHdr.payloadLength();
        if (payLen > ipSlice.remaining())
            return res;

        if (!addrs.isAcceptedDst(ipHdr.dstAddr))
            return res;

        const(ubyte)[] payload = ipSlice.data()[0 .. payLen];
        auto walk = walkIpv6ExtHeaders(ipHdr, payload);

        res.ipHdr = ipHdr;
        res.hwCsumValid = hwCsumValid;

        if (walk.verdict == ExtHdrVerdict.deliverTcp)
        {
            learnOnLinkNeighbor(ethHdr, ipHdr, nowMs);
            res.event = Ipv6RxEvent.deliverTcp;
            res.payload = walk.upperPayload;
            return res;
        }
        if (walk.verdict == ExtHdrVerdict.deliverUdp)
        {
            learnOnLinkNeighbor(ethHdr, ipHdr, nowMs);
            res.event = Ipv6RxEvent.deliverUdp;
            res.payload = walk.upperPayload;
            return res;
        }
        if (walk.verdict == ExtHdrVerdict.deliverIcmpv6)
        {
            return handleIcmpv6(ethHdr, ipHdr, walk.upperPayload, nowMs, txFrameBuf, hwCsumValid);
        }
        if (walk.verdict == ExtHdrVerdict.dropParamProb0
                || walk.verdict == ExtHdrVerdict.dropParamProb1
                || walk.verdict == ExtHdrVerdict.dropParamProb2)
        {
            if (!allowIcmpv6Error(nowMs))
                return res;
            size_t txLen = buildErrorFrame(
                ethHdr.srcMac, ICMPV6_PARAM_PROBLEM, walk.paramProblemCode,
                walk.paramProblemOffset, ipHdr, ipBytes[0 .. IPV6_HLEN + payLen], txFrameBuf
            );
            if (txLen > 0)
            {
                res.event = Ipv6RxEvent.icmpv6ErrorTx;
                res.txLen = txLen;
            }
            return res;
        }

        return res;
    }

    /// Encapsulates and prepares an IPv6 packet in `txFrameBuf`.
    /// Returns false if no route exists, payload exceeds PMTU, or NDP resolution is pending.
    /// When `ndpPending` is true, `txFrameBuf[0 .. txLen]` holds a multicast NS frame.
    bool sendPacket(const ref ubyte[16] dstIp, ubyte nextHeader,
            const(ubyte)[] payload, ulong nowMs, ubyte[] txFrameBuf,
            out size_t txLen, out bool ndpPending, const bool gso = false,
            const ubyte tos = 0, const ubyte hopLimit = 0, const bool bypassPmtu = false)
    {
        txLen = 0;
        ndpPending = false;

        ubyte[16] srcIp;
        if (!addrs.selectSource(dstIp, srcIp))
            return false;

        ubyte[6] dstMac;
        ushort effMtu = config.mtu;

        if (isMulticastIp6(dstIp))
        {
            dstMac = IpAddr.v6(dstIp).multicastEthernetMac();
        }
        else
        {
            auto route = routes.lookup(dstIp);
            if (!route.found)
                return false;
            immutable ushort linkMtu = route.mtu < config.mtu ? route.mtu : config.mtu;
            effMtu = bypassPmtu ? linkMtu : pmtu.getMtu(dstIp, linkMtu, nowMs);

            bool needMcastNs;
            if (!ndp.resolveForTx(route.nextHop, nowMs, dstMac, needMcastNs))
            {
                ndpPending = true;
                if (needMcastNs)
                {
                    ubyte[6] zeroMac;
                    txLen = buildNdpNsFrame(config.localMac, srcIp, route.nextHop,
                        false, false, zeroMac, txFrameBuf);
                }
                return false;
            }
        }

        immutable size_t ipTotal = IPV6_HLEN + payload.length;
        if (!(gso && config.txSegmentOffload) && ipTotal > effMtu)
            return false;
        if (payload.length > ushort.max)
            return false;
        immutable size_t frameLen = ETH_HLEN + ipTotal;
        if (txFrameBuf.length < frameLen)
            return false;

        EthHeader eth;
        eth.dstMac = dstMac;
        eth.srcMac = config.localMac;
        eth.etherType = ETH_P_IPV6;

        Ipv6Header ip;
        ip.setVerTcFlow(6, tos, 0);
        ip.payloadLength = cast(ushort) payload.length;
        ip.nextHeader = nextHeader;
        ip.hopLimit = hopLimit == 0 ? config.defaultHopLimit : hopLimit;
        ip.srcAddr = srcIp;
        ip.dstAddr = dstIp;

        auto m = MutPacketSlice(txFrameBuf[0 .. frameLen]);
        if (!writeEthHeader(m, eth) || !writeIpv6Header(m, ip))
            return false;
        if (payload.length > 0 && !m.writeBytes(payload))
            return false;
        txLen = frameLen;
        return true;
    }

    /// Builds an ICMPv6 Port Unreachable error frame for a closed UDP port.
    size_t buildPortUnreachable(const ref ubyte[6] dstMac, const ref Ipv6Header origHdr,
            const(ubyte)[] origIpPacket, ubyte[] txFrameBuf) const
    {
        return buildErrorFrame(dstMac, ICMPV6_DEST_UNREACH, ICMPV6_CODE_PORT_UNREACH,
            0, origHdr, origIpPacket, txFrameBuf);
    }

    /// Advances due DAD and NDP timers, emitting at most one NS probe frame into `txFrameBuf`.
    size_t tickTimers(ulong nowMs, ubyte[] txFrameBuf)
    {
        if (pendingInitialDad)
        {
            pendingInitialDad = false;
            if (addrs.isTentative(initialDadTarget))
            {
                ubyte[16] zeroSrc;
                ubyte[6] zeroMac;
                return buildNdpNsFrame(config.localMac, zeroSrc, initialDadTarget,
                    true, false, zeroMac, txFrameBuf);
            }
        }
        ubyte[16] dadTarget;
        if (addrs.tickDad(nowMs, dadTarget))
        {
            ubyte[16] zeroSrc;
            ubyte[6] zeroMac;
            return buildNdpNsFrame(config.localMac, zeroSrc, dadTarget, true, false, zeroMac, txFrameBuf);
        }

        ubyte[16] probeTarget;
        ubyte[6] probeMac;
        bool isMcast;
        if (ndp.tick(nowMs, probeTarget, probeMac, isMcast))
        {
            ubyte[16] srcIp;
            if (!addrs.selectSource(probeTarget, srcIp))
                return 0;
            return buildNdpNsFrame(config.localMac, srcIp, probeTarget, false,
                !isMcast, probeMac, txFrameBuf);
        }
        return 0;
    }

    private Ipv6DispatchResult handleIcmpv6(const ref EthHeader ethHdr,
            const ref Ipv6Header ipHdr, const(ubyte)[] icmpPayload,
            ulong nowMs, ubyte[] txFrameBuf, bool hwCsumValid)
    {
        Ipv6DispatchResult res;
        res.ipHdr = ipHdr;
        res.hwCsumValid = hwCsumValid;

        ubyte[16] replySrc;
        if (!addrs.selectSource(ipHdr.srcAddr, replySrc))
            replySrc = config.localIp;

        ubyte[] icmpTxBuf = txFrameBuf.length > ETH_HLEN + IPV6_HLEN
            ? txFrameBuf[ETH_HLEN + IPV6_HLEN .. $] : null;
        auto icmpRes = processIcmpv6Packet(ipHdr, icmpPayload, icmpTxBuf, replySrc, hwCsumValid);
        res.icmpResult = icmpRes;

        final switch (icmpRes.action)
        {
        case Icmpv6Action.invalid:
        case Icmpv6Action.none:
            return res;

        case Icmpv6Action.sendReply:
            // Past the echo budget, drop the request in silence.
            // Send no reply and no error. [Ticket 3294993c24]
            if (!allowIcmpv6Echo(nowMs))
                return res;
            immutable size_t frameLen = ETH_HLEN + IPV6_HLEN + icmpRes.txLen;
            if (txFrameBuf.length < frameLen)
                return res;
            EthHeader eth;
            eth.dstMac = ethHdr.srcMac;
            eth.srcMac = config.localMac;
            eth.etherType = ETH_P_IPV6;
            Ipv6Header ip;
            ip.setVerTcFlow(6, 0, 0);
            ip.payloadLength = cast(ushort) icmpRes.txLen;
            ip.nextHeader = IPPROTO_ICMPV6;
            ip.hopLimit = config.defaultHopLimit;
            ip.srcAddr = replySrc;
            ip.dstAddr = ipHdr.srcAddr;
            auto m = MutPacketSlice(txFrameBuf[0 .. ETH_HLEN + IPV6_HLEN]);
            if (!writeEthHeader(m, eth) || !writeIpv6Header(m, ip))
                return res;
            res.event = Ipv6RxEvent.icmpv6ReplyTx;
            res.txLen = frameLen;
            return res;

        case Icmpv6Action.pmtuUpdate:
            // The quote is attacker-fabricable. A linked socket table
            // must tie it to a live connection with the quoted sequence
            // in flight before PMTU drops (RFC 5927 section 4.1).
            // [Ticket 3610db37d5]
            if (addrs.isLocalUnicast(icmpRes.origSrcIp)
                    && !isZeroIp6(icmpRes.origDstIp)
                    && !isMulticastIp6(icmpRes.origDstIp)
                    && pmtuQuoteProved(icmpRes))
            {
                pmtu.updateFromPacketTooBig(icmpRes.origDstIp, icmpRes.nextHopMtu, nowMs);
                res.event = Ipv6RxEvent.pmtuUpdated;
            }
            return res;

        case Icmpv6Action.errorReceived:
            res.event = Ipv6RxEvent.icmpv6ErrorRecv;
            return res;

        case Icmpv6Action.ndpNs:
            return handleNdpNs(ethHdr, ipHdr, icmpPayload, nowMs, txFrameBuf);

        case Icmpv6Action.ndpNa:
            return handleNdpNa(ipHdr, icmpPayload, nowMs);

        case Icmpv6Action.ndpRa:
            res.event = Ipv6RxEvent.ndpProcessed;
            return res;
        }
    }

    /// True when a Packet Too Big quote may lower PMTU. A bare stack has
    /// no connection table, so a null verifier keeps the legacy
    /// address-only gate. A linked table demands a live TCP match with
    /// the quoted sequence in [SND.UNA, SND.NXT) per RFC 5927
    /// section 4.1. [Ticket 3610db37d5]
    private bool pmtuQuoteProved(const ref Icmpv6ProcessResult q)
    {
        if (pmtuQuoteValidator is null)
            return true;
        if (q.origProtocol != IPPROTO_TCP || !q.origSeqValid)
            return false;
        return pmtuQuoteValidator(q.origSrcIp, q.origSrcPort, q.origDstIp,
                q.origDstPort, q.origSeq);
    }

    private Ipv6DispatchResult handleNdpNs(const ref EthHeader ethHdr,
            const ref Ipv6Header ipHdr, const(ubyte)[] icmpPayload,
            ulong nowMs, ubyte[] txFrameBuf)
    {
        Ipv6DispatchResult res;
        res.ipHdr = ipHdr;

        auto s = PacketSlice(icmpPayload);
        NdpNeighborMsg ns;
        if (!parseNdpNeighborMsg(s, ns))
            return res;
        if (isMulticastIp6(ns.targetAddr))
            return res; // RFC 4861 §7.1.1

        bool hasSllao = false;
        ubyte[6] sllaoMac;
        NdpOptionView opt;
        while (s.remaining() > 0)
        {
            if (!parseNextNdpOption(s, opt))
                return res; // malformed option
            if (opt.type == NDP_OPT_SRC_LLADDR && opt.value.length >= 6)
            {
                hasSllao = true;
                sllaoMac[] = opt.value[0 .. 6];
            }
        }

        // RFC 4862 §5.4.3: DAD collision check against tentative addresses.
        if (addrs.isTentative(ns.targetAddr))
        {
            if (isZeroIp6(ipHdr.srcAddr))
                addrs.onDadCollision(ns.targetAddr, false);
            res.event = Ipv6RxEvent.ndpProcessed;
            return res;
        }

        // RFC 4861 §7.1.1: NS from unspecified :: must not include SLLAO.
        immutable bool srcZero = isZeroIp6(ipHdr.srcAddr);
        if (srcZero && hasSllao)
            return res;

        static immutable ubyte[6] zeroMac = [0, 0, 0, 0, 0, 0];
        if (hasSllao && (sllaoMac == zeroMac || (sllaoMac[0] & 0x01) != 0))
            return res;

        if (!addrs.isLocalUnicast(ns.targetAddr))
        {
            res.event = Ipv6RxEvent.ndpProcessed;
            return res;
        }

        // Record sender SLLAO only for NS targeting a local unicast address.
        if (hasSllao && !srcZero)
            ndp.onSourceLlAddr(ipHdr.srcAddr, sllaoMac, nowMs);

        // Reply with Neighbor Advertisement (RFC 4861 §7.2.4).
        immutable ubyte[16] naDstIp = srcZero ? IPV6_ALL_NODES_MCAST : ipHdr.srcAddr;
        immutable ubyte[6] naDstMac = srcZero
            ? IpAddr.v6(IPV6_ALL_NODES_MCAST).multicastEthernetMac()
            : (hasSllao ? sllaoMac : ethHdr.srcMac);
        immutable bool solicited = !srcZero;

        size_t txLen = buildNdpNaFrame(config.localMac, naDstMac, ns.targetAddr,
            naDstIp, ns.targetAddr, solicited, true, txFrameBuf);
        if (txLen > 0)
        {
            res.event = Ipv6RxEvent.ndpReplyTx;
            res.txLen = txLen;
        }
        return res;
    }

    private Ipv6DispatchResult handleNdpNa(const ref Ipv6Header ipHdr,
            const(ubyte)[] icmpPayload, ulong nowMs)
    {
        Ipv6DispatchResult res;
        res.ipHdr = ipHdr;

        auto s = PacketSlice(icmpPayload);
        NdpNeighborMsg na;
        if (!parseNdpNeighborMsg(s, na))
            return res;
        if (isMulticastIp6(na.targetAddr))
            return res;
        if (isMulticastIp6(ipHdr.dstAddr) && na.isSolicited())
            return res; // RFC 4861 §7.1.2

        bool hasTllao = false;
        ubyte[6] tllaoMac;
        NdpOptionView opt;
        while (s.remaining() > 0)
        {
            if (!parseNextNdpOption(s, opt))
                return res;
            if (opt.type == NDP_OPT_TGT_LLADDR && opt.value.length >= 6)
            {
                hasTllao = true;
                tllaoMac[] = opt.value[0 .. 6];
            }
        }

        static immutable ubyte[6] zeroMac = [0, 0, 0, 0, 0, 0];
        if (hasTllao && (tllaoMac == zeroMac || (tllaoMac[0] & 0x01) != 0))
            return res;

        if (addrs.isTentative(na.targetAddr))
        {
            addrs.onDadCollision(na.targetAddr, true);
            res.event = Ipv6RxEvent.ndpProcessed;
            return res;
        }

        ndp.onNeighborAdvert(na.targetAddr, hasTllao, tllaoMac,
            na.isSolicited(), na.isOverride(), na.isRouter(), nowMs);
        res.event = Ipv6RxEvent.ndpProcessed;
        return res;
    }

    private size_t buildErrorFrame(const ref ubyte[6] dstMac, ubyte type, ubyte code,
            uint restU32, const ref Ipv6Header origHdr, const(ubyte)[] origIpPacket,
            ubyte[] txFrameBuf) const
    {
        if (txFrameBuf.length <= ETH_HLEN + IPV6_HLEN)
            return 0;
        // Never send ICMPv6 errors to unspecified or multicast source addresses.
        if (isZeroIp6(origHdr.srcAddr) || isMulticastIp6(origHdr.srcAddr))
            return 0;
        // RFC 4443 §2.4(e.1)-(e.2): suppress errors on ICMPv6 errors and Redirect,
        // including when preceded by extension headers.
        ubyte chkHdr = origHdr.nextHeader;
        size_t chkOff = IPV6_HLEN;
        foreach (_step; 0 .. IPV6_MAX_EXT_HEADERS)
        {
            if (chkHdr != IPPROTO_HOPOPTS && chkHdr != IPPROTO_DSTOPTS && chkHdr != IPPROTO_ROUTING)
                break;
            if (chkOff + 2 > origIpPacket.length)
                break;
            immutable size_t extLen = (cast(size_t) origIpPacket[chkOff + 1] + 1) * 8;
            if (chkOff + extLen > origIpPacket.length)
                break;
            chkHdr = origIpPacket[chkOff];
            chkOff += extLen;
        }
        if (chkHdr == IPPROTO_ICMPV6 && origIpPacket.length > chkOff)
        {
            immutable ubyte origIcmpType = origIpPacket[chkOff];
            if (isIcmpv6ErrorType(origIcmpType) || origIcmpType == ICMPV6_REDIRECT)
                return 0;
        }

        ubyte[16] srcIp;
        if (!addrs.selectSource(origHdr.srcAddr, srcIp))
            return 0;

        size_t icmpLen = buildIcmpv6Error(type, code, restU32, origHdr, origIpPacket,
            srcIp, origHdr.srcAddr, txFrameBuf[ETH_HLEN + IPV6_HLEN .. $]);
        if (icmpLen == 0)
            return 0;

        EthHeader eth;
        eth.dstMac = dstMac;
        eth.srcMac = config.localMac;
        eth.etherType = ETH_P_IPV6;

        Ipv6Header ip;
        ip.setVerTcFlow(6, 0, 0);
        ip.payloadLength = cast(ushort) icmpLen;
        ip.nextHeader = IPPROTO_ICMPV6;
        ip.hopLimit = config.defaultHopLimit;
        ip.srcAddr = srcIp;
        ip.dstAddr = origHdr.srcAddr;

        auto m = MutPacketSlice(txFrameBuf[0 .. ETH_HLEN + IPV6_HLEN]);
        if (!writeEthHeader(m, eth) || !writeIpv6Header(m, ip))
            return 0;
        return ETH_HLEN + IPV6_HLEN + icmpLen;
    }
}

unittest
{
    // Two Ipv6Stack instances perform full NDP NS/NA resolution and exchange a UDP payload.
    Ipv6Config cfgA;
    cfgA.localIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    cfgA.localMac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0A];

    Ipv6Config cfgB;
    cfgB.localIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    cfgB.localMac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0B];

    Ipv6Stack a;
    Ipv6Stack b;
    assert(a.init(cfgA));
    assert(b.init(cfgB));

    ubyte[1518] frame1;
    ubyte[1518] frame2;
    size_t txLen;
    bool ndpPending;
    ubyte[4] payload = [0xCA, 0xFE, 0xBA, 0xBE];

    // 1. A tries to send to B -> triggers multicast NS
    assert(!a.sendPacket(cfgB.localIp, 17, payload[], 100, frame1[], txLen, ndpPending));
    assert(ndpPending && txLen > 0);

    // 2. B receives NS -> responds with solicited NA
    auto rb = b.receiveFrame(frame1[0 .. txLen], 110, frame2[]);
    assert(rb.event == Ipv6RxEvent.ndpReplyTx && rb.txLen > 0);

    // 3. A receives NA -> Neighbor Cache becomes REACHABLE
    auto ra = a.receiveFrame(frame2[0 .. rb.txLen], 120, frame1[]);
    assert(ra.event == Ipv6RxEvent.ndpProcessed);

    // 4. A retries send -> succeeds immediately and B delivers UDP payload
    assert(a.sendPacket(cfgB.localIp, 17, payload[], 130, frame1[], txLen, ndpPending));
    assert(!ndpPending && txLen == ETH_HLEN + IPV6_HLEN + 4);

    auto rb2 = b.receiveFrame(frame1[0 .. txLen], 140, frame2[]);
    assert(rb2.event == Ipv6RxEvent.deliverUdp);
    assert(rb2.payload == payload[]);
}
