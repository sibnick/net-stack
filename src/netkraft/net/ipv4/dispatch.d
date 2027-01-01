/// IPv4 packet dispatch, encapsulation, and Layer 2/3 stack integration.
module netkraft.net.ipv4.dispatch;

import netkraft.net.ipv4.arp : ArpCache, ArpPacketResult, ETH_BROADCAST_MAC,
    buildArpRequest, processArpPacket;
import netkraft.net.ipv4.icmp : ICMP_CODE_PORT_UNREACH, ICMP_CODE_PROTO_UNREACH,
    IcmpAction, IcmpProcessResult, buildIcmpError, isIcmpErrorType, processIcmpPacket;
import netkraft.net.ipv4.pmtu : DEFAULT_ETHER_MTU, PmtuCache;
import netkraft.net.ipv4.route : RoutingTable, ipToU32, isBroadcastIp, isMulticastIp, isZeroIp;
import netkraft.net.wire.checksum : internetChecksum, verifyChecksum;
import netkraft.net.wire.endian : writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_ARP, ETH_P_IP, EthHeader,
    ICMP_DEST_UNREACH, IPPROTO_ICMP, IPPROTO_TCP,
    IPPROTO_UDP, IPV4_FLAG_DF, IPV4_HLEN_MIN, Ipv4Header, parseEthHeader,
    parseIpv4Header, writeEthHeader, writeIpv4Header;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;

@safe @nogc nothrow:

/// Static interface configuration for an IPv4 stack instance.
struct Ipv4Config
{
    ubyte[4] localIp;
    ubyte[4] netmask;
    ubyte[4] gateway;
    ubyte[6] localMac;
    ushort mtu = DEFAULT_ETHER_MTU;
    ubyte defaultTtl = 64;
    /// TX partial-checksum offload, negotiated once at device bring-up.
    /// True only when the bound device advertises UK_NETDEV_F_PARTIAL_CSUM.
    /// TCP and UDP builders then write a checksum seed and let the device
    /// complete it. False keeps the software compute path (ticket f68a61f8b4).
    bool txChecksumOffload;
    /// TX TCP segmentation offload, negotiated once at device bring-up.
    /// True only when the bound device advertises UK_NETDEV_F_TSO4. A
    /// TCP builder may then emit one GSO frame above the interface MTU
    /// and let the device cut it. False keeps software segmentation
    /// (ticket 81e97e63fb).
    bool txSegmentOffload;
}

/// Outcome event from receiving an Ethernet frame.
enum Ipv4RxEvent : ubyte
{
    dropped = 0,
    arpProcessed = 1,
    arpReplyTx = 2,
    icmpReplyTx = 3,
    icmpErrorTx = 4,
    icmpErrorRecv = 5,
    pmtuUpdated = 6,
    deliverTcp = 7,
    deliverUdp = 8,
}

/// Result returned by Ipv4Stack.receiveFrame.
struct Ipv4DispatchResult
{
    Ipv4RxEvent event;
    Ipv4Header ipHdr;
    IcmpProcessResult icmpResult;
    const(ubyte)[] payload;
    size_t txLen;
    /// True when the device hardware-validated this frame's checksums
    /// (UK_NETBUF_F_DATA_VALID). Consumers may skip redundant software
    /// verification on such frames (ticket f68a61f8b4).
    bool hwCsumValid;
}

/// Layer 2/3 IPv4 stack combining ARP, routing, ICMP, and Path MTU Discovery.
struct Ipv4Stack
{
@safe @nogc nothrow:
    Ipv4Config config;
    ArpCache arp;
    RoutingTable routes;
    PmtuCache pmtu;
    /// Off-path PMTU quote verifier installed by the socket layer in
    /// SocketTableT.link. It takes the quoted 4-tuple plus the quoted
    /// TCP sequence number and returns true only when a live TCP
    /// connection matches and the sequence sits in [SND.UNA, SND.NXT)
    /// (RFC 5927 section 4.1). [Ticket 3610db37d5]
    /// A null verifier keeps the legacy address-only gate for bare
    /// net-layer use with no connection table.
    bool delegate(const ref ubyte[4] localIp, ushort localPort,
            const ref ubyte[4] peerIp, ushort peerPort, uint seq)
        @safe @nogc nothrow pmtuQuoteValidator;
    private ulong icmpErrWindowMs;
    private uint icmpErrCount;
    private ulong icmpEchoWindowMs;
    private uint icmpEchoCount;

    private bool allowIcmpError(ulong nowMs) pure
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
    /// RFC 4443 section 2.5 asks nodes to rate-limit ICMP replies.
    /// [Ticket 3294993c24]
    private bool allowIcmpEcho(ulong nowMs) pure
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

    /// Initializes the IPv4 stack and installs connected and default routes.
    bool init(const ref Ipv4Config cfg) pure
    {
        config = cfg;
        if (config.mtu == 0)
            config.mtu = DEFAULT_ETHER_MTU;
        if (config.defaultTtl == 0)
            config.defaultTtl = 64;
        if (arp.entryTtlMs == 0)
            arp = ArpCache.init;
        pmtu.defaultMtu = config.mtu;
        if (pmtu.agingMs == 0)
            pmtu.agingMs = PmtuCache.init.agingMs;

        static immutable ubyte[4] zeroIp = [0, 0, 0, 0];
        if (!isZeroIp(cfg.netmask))
        {
            if (!routes.addRoute(cfg.localIp, cfg.netmask, zeroIp, 10, config.mtu))
                return false;
        }
        if (!isZeroIp(cfg.gateway))
        {
            if (!routes.addRoute(zeroIp, zeroIp, cfg.gateway, 100, config.mtu))
                return false;
        }
        return true;
    }

    /// Processes a received Ethernet frame and writes any reply frame into txFrameBuf.
    /// hwCsumValid reports a device hardware-validated frame; set it when the
    /// driver flagged the buffer UK_NETBUF_F_DATA_VALID (ticket f68a61f8b4).
    Ipv4DispatchResult receiveFrame(const(ubyte)[] rxFrame, ulong nowMs,
            ubyte[] txFrameBuf, const bool hwCsumValid = false)
    {
        Ipv4DispatchResult res;
        auto frameSlice = PacketSlice(rxFrame);
        EthHeader ethHdr;
        if (!parseEthHeader(frameSlice, ethHdr))
            return res;

        ushort ethType = ethHdr.etherType();
        if (ethType == ETH_P_ARP)
            return handleArp(frameSlice.data(), nowMs, txFrameBuf);

        if (ethType != ETH_P_IP)
            return res;

        return handleIpv4(ethHdr, frameSlice.data(), nowMs, txFrameBuf, hwCsumValid);
    }

    /// Encapsulates and prepares an IPv4 packet in txFrameBuf.
    /// Returns false if no route exists, payload exceeds PMTU, or ARP
    /// resolution is pending. When arpPending is true with txLen > 0,
    /// txFrameBuf contains an ARP request frame; with txLen 0 the
    /// next hop stays unresolved and no request was due. [Ticket ba4c2aa9e1]
    /// gso true lets a GSO TCP frame pass the PMTU size test when
    /// txSegmentOffload was negotiated: the device cuts the frame before
    /// it reaches the wire. The check stays in force for every other
    /// frame. [Ticket 81e97e63fb]
    bool sendPacket(const ref ubyte[4] dstIp, ubyte protocol,
            const(ubyte)[] payload, ulong nowMs, ubyte[] txFrameBuf,
            out size_t txLen, out bool arpPending, const bool gso = false,
            const ubyte tos = 0, const ubyte ttl = 0, const bool bypassPmtu = false)
    {
        txLen = 0;
        arpPending = false;

        auto route = routes.lookup(dstIp);
        if (!route.found)
            return false;

        ushort effMtu = bypassPmtu ? route.mtu : pmtu.getMtu(dstIp, route.mtu, nowMs);
        if ((!gso || !config.txSegmentOffload) && IPV4_HLEN_MIN + payload.length > effMtu)
            return false;

        ubyte[6] dstMac;
        if (isBroadcastIp(dstIp))
        {
            dstMac = ETH_BROADCAST_MAC;
        }
        else if (!arp.lookup(route.nextHop, nowMs, dstMac))
        {
            // Resolution for the next hop is pending, so report that
            // to the caller even when the request is not due and no
            // frame leaves now (txLen 0). Callers keep the segment
            // for a retry instead of failing it, like Linux holds a
            // connection attempt on an unresolved neighbor.
            // [Ticket ba4c2aa9e1]
            if (arp.shouldSendRequest(route.nextHop, nowMs))
            {
                if (buildArpRequest(config.localIp, config.localMac,
                        route.nextHop, txFrameBuf, txLen))
                    arp.markIncomplete(route.nextHop, nowMs);
            }
            arpPending = true;
            return false;
        }

        return buildIpv4Frame(dstMac, dstIp, protocol, payload, true, txFrameBuf, txLen, tos, ttl);
    }

    /// Resolves the L2 next hop for dstIp and the time its ARP entry
    /// expires. Broadcast is pinned and never expires. False means no
    /// route or no fresh entry; this never mutates the ARP cache, so
    /// it never moves the epoch. Pair with sendFrameToMac to submit
    /// without a per-segment ARP scan. [Ticket 7aaa4d588c]
    bool nextHopMac(const ref ubyte[4] dstIp, ulong nowMs, out ubyte[6] mac, out ulong untilMs)
    {
        auto route = routes.lookup(dstIp);
        if (!route.found)
            return false;
        if (isBroadcastIp(dstIp))
        {
            mac = ETH_BROADCAST_MAC;
            untilMs = ulong.max;
            return true;
        }
        return arp.freshUntil(route.nextHop, nowMs, mac, untilMs);
    }

    /// Encapsulates a payload toward a known dstMac. False means no
    /// route or the payload exceeds the effective PMTU. gso true lets
    /// a GSO TCP frame pass the size test when txSegmentOffload was
    /// negotiated. [Ticket 7aaa4d588c, 81e97e63fb]
    bool sendFrameToMac(const ref ubyte[6] dstMac, const ref ubyte[4] dstIp,
            ubyte protocol, const(ubyte)[] payload, ulong nowMs,
            ubyte[] txFrameBuf, out size_t txLen, const bool gso = false)
    {
        txLen = 0;
        auto route = routes.lookup(dstIp);
        if (!route.found)
            return false;
        ushort effMtu = pmtu.getMtu(dstIp, route.mtu, nowMs);
        if ((!gso || !config.txSegmentOffload) && IPV4_HLEN_MIN + payload.length > effMtu)
            return false;
        return buildIpv4Frame(dstMac, dstIp, protocol, payload, true, txFrameBuf, txLen);
    }

    /// Builds an ICMP Port Unreachable frame for an undeliverable UDP or TCP packet.
    bool buildPortUnreachable(const ref Ipv4Header origHdr,
            const(ubyte)[] origIpPacket, ulong nowMs, ubyte[] txFrameBuf, out size_t txLen)
    {
        txLen = 0;
        if (!isLocalUnicast(origHdr.dstAddr))
            return false;
        if (isZeroIp(origHdr.srcAddr) || isBroadcastIp(origHdr.srcAddr)
                || isMulticastIp(origHdr.srcAddr))
            return false;
        if (origHdr.protocol == IPPROTO_ICMP && origIpPacket.length > origHdr.headerLength()
                && isIcmpErrorType(origIpPacket[origHdr.headerLength()]))
            return false;
        if (!allowIcmpError(nowMs))
            return false;

        ubyte[76] icmpBuf;
        size_t icmpLen;
        if (!buildIcmpError(ICMP_DEST_UNREACH, ICMP_CODE_PORT_UNREACH, 0,
                origIpPacket, icmpBuf[], icmpLen))
        {
            return false;
        }

        bool arpPending;
        return sendPacket(origHdr.srcAddr, IPPROTO_ICMP, icmpBuf[0 .. icmpLen],
                nowMs, txFrameBuf, txLen, arpPending);
    }

    private Ipv4DispatchResult handleArp(const(ubyte)[] arpPayload, ulong nowMs, ubyte[] txFrameBuf)
    {
        Ipv4DispatchResult res;
        size_t txLen;
        auto arpRes = processArpPacket(arp, arpPayload, config.localIp,
                config.localMac, nowMs, txFrameBuf, txLen);

        final switch (arpRes)
        {
        case ArpPacketResult.replyGenerated:
            res.event = Ipv4RxEvent.arpReplyTx;
            res.txLen = txLen;
            break;
        case ArpPacketResult.updated:
            res.event = Ipv4RxEvent.arpProcessed;
            break;
        case ArpPacketResult.ignored:
        case ArpPacketResult.invalid:
            res.event = Ipv4RxEvent.dropped;
            break;
        }
        return res;
    }

    private Ipv4DispatchResult handleIpv4(const ref EthHeader rxEth, const(ubyte)[] ipPacket,
            ulong nowMs, ubyte[] txFrameBuf, const bool hwCsumValid = false)
    {
        Ipv4DispatchResult res;
        res.hwCsumValid = hwCsumValid;
        auto ipSlice = PacketSlice(ipPacket);
        Ipv4Header ipHdr;
        if (!parseIpv4Header(ipSlice, ipHdr) || !ipHdr.isValid())
            return res;

        size_t ihlBytes = ipHdr.headerLength();
        ushort totalLen = ipHdr.totalLength();
        if (totalLen > ipPacket.length || ihlBytes > totalLen)
            return res;

        // Ticket f68a61f8b4: a device-flagged frame passed the hardware
        // L3 check, so the software header verify is redundant. Without
        // the flag the software verify stays, as on host and tap devices
        // that report no offload.
        if (!hwCsumValid && !verifyChecksum(ipPacket[0 .. ihlBytes]))
            return res;

        // Drop fragmented IPv4 packets in this Phase 3 baseline.
        if (ipHdr.moreFragments() || ipHdr.fragOffset() != 0)
            return res;

        if (!isForThisHost(ipHdr.dstAddr))
            return res;

        // Learn the sender's MAC passively only for local unicast packets with a
        // valid unicast source MAC. Insert when on-link and absent, or refresh
        // timestamp when the MAC matches. Never overwrite an existing entry's MAC
        // passively from an unauthenticated IPv4 packet. [Ticket 17801cc675]
        static immutable ubyte[6] zeroMac = [0, 0, 0, 0, 0, 0];
        if (isLocalUnicast(ipHdr.dstAddr)
                && !isZeroIp(ipHdr.srcAddr)
                && !isBroadcastIp(ipHdr.srcAddr)
                && !isMulticastIp(ipHdr.srcAddr)
                && rxEth.srcMac != zeroMac
                && (rxEth.srcMac[0] & 0x01) == 0)
        {
            ubyte[6] cachedMac;
            if (arp.lookup(ipHdr.srcAddr, nowMs, cachedMac))
            {
                if (cachedMac == rxEth.srcMac)
                    arp.update(ipHdr.srcAddr, rxEth.srcMac, nowMs);
            }
            else if (isOnLink(ipHdr.srcAddr))
            {
                arp.update(ipHdr.srcAddr, rxEth.srcMac, nowMs);
            }
        }

        const(ubyte)[] l4Payload = ipPacket[ihlBytes .. totalLen];
        res.ipHdr = ipHdr;

        if (ipHdr.protocol == IPPROTO_ICMP)
        {
            return handleIcmp(rxEth, ipHdr, l4Payload, nowMs, txFrameBuf);
        }
        if (ipHdr.protocol == IPPROTO_TCP)
        {
            res.event = Ipv4RxEvent.deliverTcp;
            res.payload = l4Payload;
            return res;
        }
        if (ipHdr.protocol == IPPROTO_UDP)
        {
            res.event = Ipv4RxEvent.deliverUdp;
            res.payload = l4Payload;
            return res;
        }

        // Send ICMP Protocol Unreachable for unknown protocols on unicast destination.
        if (isLocalUnicast(ipHdr.dstAddr)
                && !isZeroIp(ipHdr.srcAddr)
                && !isBroadcastIp(ipHdr.srcAddr)
                && !isMulticastIp(ipHdr.srcAddr)
                && allowIcmpError(nowMs))
        {
            ubyte[76] icmpErr;
            size_t icmpErrLen;
            if (buildIcmpError(ICMP_DEST_UNREACH, ICMP_CODE_PROTO_UNREACH, 0,
                    ipPacket[0 .. totalLen], icmpErr[], icmpErrLen))
            {
                size_t txLen;
                if (buildIpv4Frame(rxEth.srcMac, ipHdr.srcAddr, IPPROTO_ICMP,
                        icmpErr[0 .. icmpErrLen], false, txFrameBuf, txLen))
                {
                    res.event = Ipv4RxEvent.icmpErrorTx;
                    res.txLen = txLen;
                }
            }
        }
        return res;
    }

    private Ipv4DispatchResult handleIcmp(const ref EthHeader rxEth,
            const ref Ipv4Header ipHdr, const(ubyte)[] l4Payload, ulong nowMs, ubyte[] txFrameBuf)
    {
        Ipv4DispatchResult res;
        res.ipHdr = ipHdr;

        ubyte[] replyBuf = txFrameBuf.length > ETH_HLEN + IPV4_HLEN_MIN
            ? txFrameBuf[ETH_HLEN + IPV4_HLEN_MIN .. $] : null;
        if (replyBuf.length < l4Payload.length)
            return res;

        auto icmpRes = processIcmpPacket(l4Payload, replyBuf);
        res.icmpResult = icmpRes;

        if (icmpRes.action == IcmpAction.sendReply)
        {
            if (!isLocalUnicast(ipHdr.dstAddr)
                    || isZeroIp(ipHdr.srcAddr)
                    || isBroadcastIp(ipHdr.srcAddr)
                    || isMulticastIp(ipHdr.srcAddr))
                return res;
            // Past the echo budget, drop the request in silence.
            // Send no reply and no error. [Ticket 3294993c24]
            if (!allowIcmpEcho(nowMs))
                return res;
            size_t txLen;
            immutable size_t frameLen = ETH_HLEN + IPV4_HLEN_MIN + icmpRes.txLen;
            if (txFrameBuf.length < frameLen)
                return res;
            EthHeader eth;
            eth.dstMac = rxEth.srcMac;
            eth.srcMac = config.localMac;
            eth.etherType(ETH_P_IP);
            Ipv4Header ipOut;
            ipOut.setVersionIhl(4, 5);
            ipOut.totalLength(cast(ushort)(IPV4_HLEN_MIN + icmpRes.txLen));
            // RFC 6864 section 4: the reply is an atomic DF datagram, so
            // the Identification field is not in use. Send zero. A counter
            // here would be an off-path packet-count side channel.
            // [Ticket f8518e704f]
            ipOut.identification(0);
            ipOut.setFlagsFragOffset(IPV4_FLAG_DF, 0);
            ipOut.ttl = config.defaultTtl;
            ipOut.protocol = IPPROTO_ICMP;
            ipOut.srcAddr = config.localIp;
            ipOut.dstAddr = ipHdr.srcAddr;
            auto m = MutPacketSlice(txFrameBuf[0 .. ETH_HLEN + IPV4_HLEN_MIN]);
            if (writeEthHeader(m, eth) && writeIpv4Header(m, ipOut))
            {
                writeU16BE(txFrameBuf[ETH_HLEN + 10 .. ETH_HLEN + 12],
                        internetChecksum(txFrameBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));
                txLen = frameLen;
                res.event = Ipv4RxEvent.icmpReplyTx;
                res.txLen = txLen;
            }
        }
        else if (icmpRes.action == IcmpAction.pmtuUpdate)
        {
            // Verify the quoted inner header originated from this host before
            // lowering PMTU to prevent off-path PMTU reduction DoS. The quote
            // is attacker-fabricable, so a linked socket table must also tie
            // it to a live connection with the sequence in flight (RFC 5927
            // section 4.1). [Ticket 3610db37d5]
            if (icmpRes.origSrcIp == config.localIp
                    && !isZeroIp(icmpRes.origDstIp)
                    && !isBroadcastIp(icmpRes.origDstIp)
                    && !isMulticastIp(icmpRes.origDstIp)
                    && pmtuQuoteProved(icmpRes))
            {
                pmtu.updateFromFragNeeded(icmpRes.origDstIp, icmpRes.nextHopMtu, nowMs);
                res.event = Ipv4RxEvent.pmtuUpdated;
            }
        }
        else if (icmpRes.action == IcmpAction.errorReceived)
        {
            res.event = Ipv4RxEvent.icmpErrorRecv;
        }
        return res;
    }

    /// True when a Frag Needed quote may lower PMTU. A bare stack has
    /// no connection table, so a null verifier keeps the legacy
    /// address-only gate. A linked table demands a live TCP match with
    /// the quoted sequence in [SND.UNA, SND.NXT) per RFC 5927
    /// section 4.1. [Ticket 3610db37d5]
    private bool pmtuQuoteProved(const ref IcmpProcessResult q)
    {
        if (pmtuQuoteValidator is null)
            return true;
        if (q.origProtocol != IPPROTO_TCP || !q.origSeqValid)
            return false;
        return pmtuQuoteValidator(q.origSrcIp, q.origSrcPort, q.origDstIp,
                q.origDstPort, q.origSeq);
    }

    private bool isLocalUnicast(const ref ubyte[4] dstIp) const pure
    {
        return dstIp == config.localIp;
    }

    /// Returns true when ip is directly reachable on the local link:
    /// a connected route matches it, or it shares the local subnet under
    /// the configured netmask. [Ticket 17801cc675]
    private bool isOnLink(const ref ubyte[4] ip) const pure
    {
        auto route = routes.lookup(ip);
        if (route.found)
            return route.onLink;
        if (!isZeroIp(config.netmask))
            return (ipToU32(ip) & ipToU32(config.netmask)) == (
                    ipToU32(config.localIp) & ipToU32(config.netmask));
        return false;
    }

    private bool isForThisHost(const ref ubyte[4] dstIp) const pure
    {
        if (dstIp == config.localIp || isBroadcastIp(dstIp))
            return true;

        if (!isZeroIp(config.netmask))
        {
            uint local = ipToU32(config.localIp);
            uint mask = ipToU32(config.netmask);
            uint dst = ipToU32(dstIp);
            uint directedBcast = (local & mask) | (~mask);
            if (dst == directedBcast)
                return true;
        }
        return isMulticastIp(dstIp);
    }

    private bool buildIpv4Frame(const ref ubyte[6] dstMac, const ref ubyte[4] dstIp,
            ubyte protocol, const(ubyte)[] payload, bool setDontFragment,
            ubyte[] txFrameBuf, out size_t txLen, const ubyte tos = 0, const ubyte ttl = 0)
    {
        txLen = 0;
        size_t ipTotalLen = IPV4_HLEN_MIN + payload.length;
        size_t totalFrameLen = ETH_HLEN + ipTotalLen;
        if (ipTotalLen > ushort.max || txFrameBuf.length < totalFrameLen)
            return false;

        EthHeader eth;
        eth.dstMac = dstMac;
        eth.srcMac = config.localMac;
        eth.etherType(ETH_P_IP);

        Ipv4Header ip;
        ip.setVersionIhl(4, 5);
        ip.dscpEcn = tos;
        ip.totalLength(cast(ushort) ipTotalLen);
        // RFC 6864 section 4: all callers build atomic datagrams and the
        // stack never reassembles, so Identification is not in use. Send
        // zero. A counter here would be an off-path packet-count side
        // channel. [Ticket f8518e704f]
        ip.identification(0);
        ip.setFlagsFragOffset(setDontFragment ? IPV4_FLAG_DF : 0, 0);
        ip.ttl = ttl == 0 ? config.defaultTtl : ttl;
        ip.protocol = protocol;
        ip.checksum(0);
        ip.srcAddr = config.localIp;
        ip.dstAddr = dstIp;

        auto outSlice = MutPacketSlice(txFrameBuf[0 .. totalFrameLen]);
        if (!writeEthHeader(outSlice, eth))
            return false;
        if (!writeIpv4Header(outSlice, ip))
            return false;
        if (!outSlice.writeBytes(payload))
            return false;

        ushort csum = internetChecksum(txFrameBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
        writeU16BE(txFrameBuf[ETH_HLEN + 10 .. ETH_HLEN + 12], csum);

        txLen = totalFrameLen;
        return true;
    }
}

unittest
{
    Ipv4Stack stack;
    Ipv4Config cfg;
    cfg.localIp = [10, 0, 2, 15];
    cfg.netmask = [255, 255, 255, 0];
    cfg.gateway = [10, 0, 2, 2];
    cfg.localMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    assert(stack.init(cfg));

    static immutable ubyte[4] peerIp = [10, 0, 2, 2];
    static immutable ubyte[6] peerMac = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];

    // 1. Sending to an unresolved peer triggers an ARP request.
    ubyte[1514] txBuf;
    size_t txLen;
    bool arpPending;
    static immutable ubyte[4] udpPayload = [0x11, 0x22, 0x33, 0x44];
    assert(!stack.sendPacket(peerIp, IPPROTO_UDP, udpPayload[], 100, txBuf[], txLen, arpPending));
    assert(arpPending);
    assert(txLen == ETH_HLEN + 28);

    // 2. Receive an ICMP Echo Request from peer and verify Echo Reply frame.
    ubyte[64] rxEcho;
    EthHeader rxEth;
    rxEth.dstMac = cfg.localMac;
    rxEth.srcMac = peerMac;
    rxEth.etherType(ETH_P_IP);

    Ipv4Header rxIp;
    rxIp.setVersionIhl(4, 5);
    rxIp.totalLength(cast(ushort)(IPV4_HLEN_MIN + 12));
    rxIp.ttl = 64;
    rxIp.protocol = IPPROTO_ICMP;
    rxIp.srcAddr = peerIp;
    rxIp.dstAddr = cfg.localIp;

    auto rxSlice = MutPacketSlice(rxEcho[0 .. ETH_HLEN + IPV4_HLEN_MIN + 12]);
    assert(writeEthHeader(rxSlice, rxEth));
    assert(writeIpv4Header(rxSlice, rxIp));
    // ICMP Echo Request (8 bytes header + 4 bytes data).
    assert(rxSlice.writeU8(8));
    assert(rxSlice.writeU8(0));
    assert(rxSlice.writeU16BE(0));
    assert(rxSlice.writeU16BE(0x0042));
    assert(rxSlice.writeU16BE(0x0001));
    assert(rxSlice.writeBytes(udpPayload[]));

    ushort ipCsum = internetChecksum(rxEcho[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    writeU16BE(rxEcho[ETH_HLEN + 10 .. ETH_HLEN + 12], ipCsum);
    ushort icmpCsum = internetChecksum(
            rxEcho[ETH_HLEN + IPV4_HLEN_MIN .. ETH_HLEN + IPV4_HLEN_MIN + 12]);
    writeU16BE(rxEcho[ETH_HLEN + IPV4_HLEN_MIN + 2 .. ETH_HLEN + IPV4_HLEN_MIN + 4], icmpCsum);

    auto res = stack.receiveFrame(rxEcho[0 .. ETH_HLEN + IPV4_HLEN_MIN + 12], 200, txBuf[]);
    assert(res.event == Ipv4RxEvent.icmpReplyTx);
    assert(res.txLen == ETH_HLEN + IPV4_HLEN_MIN + 12);
    assert(txBuf[0 .. 6] == peerMac);
    assert(txBuf[ETH_HLEN + IPV4_HLEN_MIN] == 0); // Echo Reply

    // 3. Peer MAC is now in ARP cache, so sendPacket succeeds with DF set.
    assert(stack.sendPacket(peerIp, IPPROTO_UDP, udpPayload[], 250, txBuf[], txLen, arpPending));
    assert(!arpPending);
    assert(txLen == ETH_HLEN + IPV4_HLEN_MIN + udpPayload.length);
    assert(verifyChecksum(txBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));
}
