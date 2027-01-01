/// RFC 4861 Neighbor Discovery Protocol (NDP) Neighbor Cache synthesized from
/// `spec/ipv6/NDP_hostLTS.lem` (`Ticket d206f61bbb`).
module netkraft.net.ipv6.ndp;

import netkraft.net.ipv6.route : isZeroIp6;
import netkraft.net.wire.addr : IpAddr;
import netkraft.net.wire.checksum : icmpv6Checksum;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IPV6, EthHeader, writeEthHeader;
import netkraft.net.wire.ipv6 : ICMPV6_NEIGHBOR_ADVERT, ICMPV6_NEIGHBOR_SOLICIT,
    IPPROTO_ICMPV6, IPV6_HLEN, Ipv6Header, NDP_NA_FLAG_OVERRIDE,
    NDP_NA_FLAG_SOLICITED,
    NDP_NEIGHBOR_MSG_LEN, NDP_OPT_SRC_LLADDR, NDP_OPT_TGT_LLADDR,
    NdpNeighborMsg, writeIpv6Header, writeNdpNeighborMsg;
import netkraft.net.wire.slice : MutPacketSlice;

@safe @nogc nothrow pure:

mixin(import("ipv6_synth_data.d"));

static assert(IPV6_SYNTH_ABI == 1, "ipv6_synth_data.d ABI mismatch");
static assert(NDP_NUM_STATES == 6);
static assert(NDP_NUM_EVENTS == 14);
static assert(NDP_NUM_ACTIONS == 9);

/// Fixed Neighbor Cache capacity (zero runtime allocation).
enum size_t NDP_CACHE_SIZE = 64;

/// RFC 4861 Section 10 protocol constants (milliseconds).
enum ulong NDP_RETRANS_TIMER_MS = 1_000;
enum ulong NDP_REACHABLE_TIME_MS = 30_000;
enum ulong NDP_DELAY_FIRST_PROBE_MS = 5_000;
enum ubyte NDP_MAX_MULTICAST_SOLICIT = 3;
enum ubyte NDP_MAX_UNICAST_SOLICIT = 3;

/// Neighbor Cache states mirroring `ndp_state` in `spec/ipv6/IPv6_baseTypes.lem`.
enum NdpState : ubyte
{
    none = 0,
    incomplete = 1,
    reachable = 2,
    stale = 3,
    delay = 4,
    probe = 5,
}

static assert(NdpState.max + 1 == NDP_NUM_STATES);

/// Neighbor Cache events mirroring `ndp_event` in `spec/ipv6/IPv6_baseTypes.lem`.
enum NdpEvent : ubyte
{
    txPacket = 0,
    rxNaSolicitedSameLl = 1,
    rxNaSolicitedDiffLlOverride = 2,
    rxNaSolicitedDiffLlNoOverride = 3,
    rxNaSolicitedNoLl = 4,
    rxNaUnsolicitedDiffLlOverride = 5,
    rxNaUnsolicitedSameLl = 6,
    rxSllaoDiffLl = 7,
    rxSllaoNew = 8,
    upperLayerConfirm = 9,
    timerRetransMore = 10,
    timerRetransExhausted = 11,
    timerReachable = 12,
    timerDelay = 13,
}

static assert(NdpEvent.max + 1 == NDP_NUM_EVENTS);

/// Neighbor Cache actions mirroring `ndp_action` in `spec/ipv6/IPv6_baseTypes.lem`.
enum NdpAction : ubyte
{
    none = 0,
    sendMcastNs = 1,
    sendUcastNs = 2,
    updateLlAndFlush = 3,
    updateLlStale = 4,
    armReachable = 5,
    armDelay = 6,
    dropEntry = 7,
    sendPacket = 8,
}

static assert(NdpAction.max + 1 == NDP_NUM_ACTIONS);

/// Outcome of one Lem-synthesized NDP state transition.
struct NdpTransition
{
    NdpState nextState;
    NdpAction action;
    bool defined;
}

/// Evaluates one Neighbor Cache transition from the Lem-synthesized `ndp_step` table.
NdpTransition ndpStep(NdpState cur, NdpEvent ev)
{
    immutable size_t idx = cast(size_t) cur * NDP_NUM_EVENTS + cast(size_t) ev;
    return NdpTransition(cast(NdpState) NDP_NEXT_STATE[idx],
            cast(NdpAction) NDP_ACTION[idx], NDP_DEFINED[idx]);
}

/// One Neighbor Cache entry.
struct NdpEntry
{
    ubyte[16] ip;
    ubyte[6] mac;
    NdpState state;
    bool isRouter;
    ubyte probesLeft;
    ulong timerMs;
    ulong lastUsedMs;
}

/// Fixed-capacity RFC 4861 Neighbor Cache driven by `ndpStep`.
struct NdpCache
{
@safe @nogc nothrow pure:
    NdpEntry[NDP_CACHE_SIZE] entries;
    ulong retransTimerMs = NDP_RETRANS_TIMER_MS;
    ulong reachableTimeMs = NDP_REACHABLE_TIME_MS;
    ulong delayFirstProbeMs = NDP_DELAY_FIRST_PROBE_MS;
    private uint generation_;

    /// Monotonic counter incremented when a neighbor address is learned or updated.
    uint generation() const
    {
        return generation_;
    }

    /// Returns true when an entry exists for ip.
    bool hasEntry(const ref ubyte[16] ip) const
    {
        return findSlot(ip) >= 0;
    }

    /// True when the cache can hand a usable MAC for ip to the
    /// transmitter right now: the entry is reachable, stale, or
    /// delay. Read-only: unlike resolveForTx it never moves a state
    /// and never arms a timer. [Ticket ee381e295a]
    bool hasUsableNeighbor(const ref ubyte[16] ip) const
    {
        ptrdiff_t idx = findSlot(ip);
        if (idx < 0)
            return false;
        immutable NdpState st = entries[idx].state;
        return st == NdpState.reachable || st == NdpState.stale || st == NdpState.delay;
    }

    /// Inserts or updates a static reachable entry (useful for tests and static peers).
    void insertStatic(const ref ubyte[16] ip, const ref ubyte[6] mac, ulong nowMs)
    {
        size_t idx = findOrAllocSlot(ip);
        entries[idx].ip = ip;
        entries[idx].mac = mac;
        entries[idx].state = NdpState.reachable;
        entries[idx].probesLeft = 0;
        entries[idx].timerMs = nowMs + reachableTimeMs;
        entries[idx].lastUsedMs = nowMs;
        generation_ += 1;
    }

    /// Removes an entry for ip. Returns true if removed.
    bool remove(const ref ubyte[16] ip)
    {
        ptrdiff_t idx = findSlot(ip);
        if (idx < 0)
            return false;
        entries[idx] = NdpEntry.init;
        return true;
    }

    /// Resolves `nextHopIp` for transmission.
    /// Returns true when a link-layer address is immediately available in `outMac`.
    /// When false, `needMcastNs` indicates whether the caller should emit a multicast NS.
    bool resolveForTx(const ref ubyte[16] nextHopIp, ulong nowMs,
            out ubyte[6] outMac, out bool needMcastNs)
    {
        needMcastNs = false;
        ptrdiff_t existing = findSlot(nextHopIp);
        immutable NdpState cur = existing >= 0 ? entries[existing].state : NdpState.none;
        immutable auto tr = ndpStep(cur, NdpEvent.txPacket);

        if (existing < 0)
        {
            size_t idx = findOrAllocSlot(nextHopIp);
            entries[idx] = NdpEntry.init;
            entries[idx].ip = nextHopIp;
            entries[idx].state = tr.nextState;
            entries[idx].probesLeft = NDP_MAX_MULTICAST_SOLICIT > 0
                ? cast(ubyte)(NDP_MAX_MULTICAST_SOLICIT - 1) : 0;
            entries[idx].timerMs = nowMs + retransTimerMs;
            entries[idx].lastUsedMs = nowMs;
            needMcastNs = (tr.action == NdpAction.sendMcastNs);
            return false;
        }

        auto e = &entries[existing];
        e.state = tr.nextState;
        e.lastUsedMs = nowMs;
        if (tr.action == NdpAction.armDelay)
        {
            e.timerMs = nowMs + delayFirstProbeMs;
            outMac = e.mac;
            return true;
        }
        if (tr.action == NdpAction.sendPacket)
        {
            outMac = e.mac;
            return true;
        }
        needMcastNs = (tr.action == NdpAction.sendMcastNs);
        return false;
    }

    /// Applies an incoming Neighbor Advertisement per RFC 4861 §7.2.5.
    void onNeighborAdvert(const ref ubyte[16] targetIp, bool hasTllao,
            const ref ubyte[6] tllaoMac, bool solicited, bool override_, bool isRouter, ulong nowMs)
    {
        ptrdiff_t idx = findSlot(targetIp);
        if (idx < 0)
            return; // RFC 4861 §7.2.5: silently discard NA if no Neighbor Cache entry exists.

        auto e = &entries[idx];
        immutable bool sameLl = hasTllao && (e.mac == tllaoMac);

        NdpEvent ev;
        if (solicited)
        {
            if (!hasTllao)
                ev = NdpEvent.rxNaSolicitedNoLl;
            else if (sameLl)
                ev = NdpEvent.rxNaSolicitedSameLl;
            else if (override_)
                ev = NdpEvent.rxNaSolicitedDiffLlOverride;
            else
                ev = NdpEvent.rxNaSolicitedDiffLlNoOverride;
        }
        else
        {
            if (hasTllao && !sameLl && override_)
                ev = NdpEvent.rxNaUnsolicitedDiffLlOverride;
            else
                ev = NdpEvent.rxNaUnsolicitedSameLl;
        }

        immutable auto tr = ndpStep(e.state, ev);
        immutable bool shouldUpdateRouter = solicited ? (tr.action == NdpAction.updateLlAndFlush
                || tr.action == NdpAction.armReachable || !hasTllao || sameLl || override_) : (
                tr.action == NdpAction.updateLlAndFlush
                || tr.action == NdpAction.updateLlStale || override_ || sameLl);
        e.state = tr.nextState;
        if (shouldUpdateRouter)
            e.isRouter = isRouter;
        e.lastUsedMs = nowMs;

        if (tr.action == NdpAction.updateLlAndFlush)
        {
            if (hasTllao)
                e.mac = tllaoMac;
            e.probesLeft = 0;
            e.timerMs = (e.state == NdpState.reachable) ? (nowMs + reachableTimeMs) : 0;
            generation_ += 1;
        }
        else if (tr.action == NdpAction.updateLlStale)
        {
            if (hasTllao)
                e.mac = tllaoMac;
            e.probesLeft = 0;
            e.timerMs = 0;
            generation_ += 1;
        }
        else if (tr.action == NdpAction.armReachable)
        {
            e.probesLeft = 0;
            e.timerMs = nowMs + reachableTimeMs;
        }
    }

    /// Applies a Source Link-Layer Address Option (SLLAO) from NS/RS/RA.
    void onSourceLlAddr(const ref ubyte[16] srcIp, const ref ubyte[6] sllaoMac, ulong nowMs)
    {
        if (isZeroIp6(srcIp))
            return;
        ptrdiff_t idx = findSlot(srcIp);
        if (idx < 0)
        {
            size_t slot = findOrAllocSlot(srcIp);
            immutable auto tr = ndpStep(NdpState.none, NdpEvent.rxSllaoNew);
            entries[slot] = NdpEntry.init;
            entries[slot].ip = srcIp;
            entries[slot].mac = sllaoMac;
            entries[slot].state = tr.nextState;
            entries[slot].lastUsedMs = nowMs;
            generation_ += 1;
            return;
        }
        auto e = &entries[idx];
        if (e.state != NdpState.incomplete && e.mac == sllaoMac)
            return;
        immutable auto tr = ndpStep(e.state, NdpEvent.rxSllaoDiffLl);
        e.state = tr.nextState;
        e.mac = sllaoMac;
        e.probesLeft = 0;
        e.timerMs = 0;
        e.lastUsedMs = nowMs;
        generation_ += 1;
    }

    /// Upper-layer forward reachability confirmation (e.g. TCP ACK progress).
    void confirmReachable(const ref ubyte[16] ip, ulong nowMs)
    {
        ptrdiff_t idx = findSlot(ip);
        if (idx < 0)
            return;
        auto e = &entries[idx];
        immutable auto tr = ndpStep(e.state, NdpEvent.upperLayerConfirm);
        if (!tr.defined)
            return;
        e.state = tr.nextState;
        if (tr.action == NdpAction.armReachable)
            e.timerMs = nowMs + reachableTimeMs;
    }

    /// Advances due NDP timers at `nowMs`. Returns true if an NS probe must be emitted.
    bool tick(ulong nowMs, out ubyte[16] probeTarget, out ubyte[6] probeMac, out bool isMulticast)
    {
        foreach (ref e; entries)
        {
            if (e.state == NdpState.none || e.state == NdpState.stale)
                continue;
            if (e.timerMs == 0 || nowMs < e.timerMs)
                continue;

            if (e.state == NdpState.reachable)
            {
                immutable auto tr = ndpStep(e.state, NdpEvent.timerReachable);
                e.state = tr.nextState;
                e.timerMs = 0;
                continue;
            }
            if (e.state == NdpState.delay)
            {
                immutable auto tr = ndpStep(e.state, NdpEvent.timerDelay);
                e.state = tr.nextState;
                e.probesLeft = NDP_MAX_UNICAST_SOLICIT > 0
                    ? cast(ubyte)(NDP_MAX_UNICAST_SOLICIT - 1) : 0;
                e.timerMs = nowMs + retransTimerMs;
                if (tr.action == NdpAction.sendUcastNs)
                {
                    probeTarget = e.ip;
                    probeMac = e.mac;
                    isMulticast = false;
                    return true;
                }
                continue;
            }
            if (e.state == NdpState.incomplete || e.state == NdpState.probe)
            {
                immutable auto ev = e.probesLeft > 0 ? NdpEvent.timerRetransMore
                    : NdpEvent.timerRetransExhausted;
                immutable auto tr = ndpStep(e.state, ev);
                e.state = tr.nextState;
                if (tr.action == NdpAction.dropEntry)
                {
                    e = NdpEntry.init;
                    continue;
                }
                e.probesLeft -= 1;
                e.timerMs = nowMs + retransTimerMs;
                if (tr.action == NdpAction.sendMcastNs || tr.action == NdpAction.sendUcastNs)
                {
                    probeTarget = e.ip;
                    probeMac = e.mac;
                    isMulticast = (tr.action == NdpAction.sendMcastNs);
                    return true;
                }
            }
        }
        return false;
    }

    ptrdiff_t findSlot(const ref ubyte[16] ip) const
    {
        foreach (i, ref e; entries)
            if (e.state != NdpState.none && e.ip == ip)
                return cast(ptrdiff_t) i;
        return -1;
    }

    private size_t findOrAllocSlot(const ref ubyte[16] ip) const
    {
        size_t emptyIdx = entries.length;
        size_t oldestIdx = 0;
        ulong oldestTs = ulong.max;
        foreach (i, ref e; entries)
        {
            if (e.state != NdpState.none && e.ip == ip)
                return i;
            if (e.state == NdpState.none)
            {
                if (emptyIdx == entries.length)
                    emptyIdx = i;
                continue;
            }
            if (e.lastUsedMs < oldestTs)
            {
                oldestTs = e.lastUsedMs;
                oldestIdx = i;
            }
        }
        return emptyIdx < entries.length ? emptyIdx : oldestIdx;
    }
}

/// Builds a complete Ethernet + IPv6 + ICMPv6 Neighbor Solicitation frame.
/// When `isDad` is true, srcIp must be `::` and no SLLAO option is included (RFC 4862 §5.4.2).
/// When `unicastDstMac` is non-null, sends a unicast NUD probe; otherwise sends to solicited-node multicast.
size_t buildNdpNsFrame(const ref ubyte[6] localMac, const ref ubyte[16] srcIp,
        const ref ubyte[16] targetIp, bool isDad, bool isUnicast,
        const ref ubyte[6] unicastDstMac, ubyte[] outBuf)
{
    immutable size_t optLen = isDad ? 0 : 8;
    immutable size_t icmpLen = NDP_NEIGHBOR_MSG_LEN + optLen;
    immutable size_t totalLen = ETH_HLEN + IPV6_HLEN + icmpLen;
    if (outBuf.length < totalLen)
        return 0;

    immutable IpAddr targetAddr = IpAddr.v6(targetIp);
    immutable IpAddr dstAddr = isUnicast ? targetAddr : targetAddr.solicitedNodeMulticast();
    immutable ubyte[16] dstIp = dstAddr.asV6();
    immutable ubyte[6] dstMac = isUnicast ? unicastDstMac : dstAddr.multicastEthernetMac();

    EthHeader eth;
    eth.dstMac = dstMac;
    eth.srcMac = localMac;
    eth.etherType = ETH_P_IPV6;

    Ipv6Header ip;
    ip.setVerTcFlow(6, 0, 0);
    ip.payloadLength = cast(ushort) icmpLen;
    ip.nextHeader = IPPROTO_ICMPV6;
    ip.hopLimit = 255; // RFC 4861 mandatory Hop Limit
    ip.srcAddr = srcIp;
    ip.dstAddr = dstIp;

    NdpNeighborMsg ns;
    ns.icmp.type = ICMPV6_NEIGHBOR_SOLICIT;
    ns.icmp.code = 0;
    ns.targetAddr = targetIp;

    auto m = MutPacketSlice(outBuf[0 .. totalLen]);
    if (!writeEthHeader(m, eth) || !writeIpv6Header(m, ip) || !writeNdpNeighborMsg(m, ns))
        return 0;
    if (!isDad)
    {
        ubyte[] opt;
        if (!m.take(8, opt))
            return 0;
        opt[0] = NDP_OPT_SRC_LLADDR;
        opt[1] = 1; // 1 * 8 = 8 bytes
        opt[2 .. 8] = localMac[];
    }

    ubyte[] icmpSlice = outBuf[ETH_HLEN + IPV6_HLEN .. totalLen];
    ushort csum = icmpv6Checksum(ip.srcAddr, ip.dstAddr, icmpSlice);
    icmpSlice[2] = cast(ubyte)(csum >> 8);
    icmpSlice[3] = cast(ubyte)(csum & 0xFF);
    return totalLen;
}

/// Builds a complete Ethernet + IPv6 + ICMPv6 Neighbor Advertisement frame with TLLAO.
size_t buildNdpNaFrame(const ref ubyte[6] localMac, const ref ubyte[6] dstMac,
        const ref ubyte[16] srcIp, const ref ubyte[16] dstIp,
        const ref ubyte[16] targetIp, bool solicited, bool override_, ubyte[] outBuf)
{
    immutable size_t icmpLen = NDP_NEIGHBOR_MSG_LEN + 8;
    immutable size_t totalLen = ETH_HLEN + IPV6_HLEN + icmpLen;
    if (outBuf.length < totalLen)
        return 0;

    EthHeader eth;
    eth.dstMac = dstMac;
    eth.srcMac = localMac;
    eth.etherType = ETH_P_IPV6;

    Ipv6Header ip;
    ip.setVerTcFlow(6, 0, 0);
    ip.payloadLength = cast(ushort) icmpLen;
    ip.nextHeader = IPPROTO_ICMPV6;
    ip.hopLimit = 255; // RFC 4861 mandatory Hop Limit
    ip.srcAddr = srcIp;
    ip.dstAddr = dstIp;

    NdpNeighborMsg na;
    na.icmp.type = ICMPV6_NEIGHBOR_ADVERT;
    na.icmp.code = 0;
    ubyte flags = 0;
    if (solicited)
        flags |= NDP_NA_FLAG_SOLICITED;
    if (override_)
        flags |= NDP_NA_FLAG_OVERRIDE;
    na.naFlags = flags;
    na.targetAddr = targetIp;

    auto m = MutPacketSlice(outBuf[0 .. totalLen]);
    if (!writeEthHeader(m, eth) || !writeIpv6Header(m, ip) || !writeNdpNeighborMsg(m, na))
        return 0;
    ubyte[] opt;
    if (!m.take(8, opt))
        return 0;
    opt[0] = NDP_OPT_TGT_LLADDR;
    opt[1] = 1;
    opt[2 .. 8] = localMac[];

    ubyte[] icmpSlice = outBuf[ETH_HLEN + IPV6_HLEN .. totalLen];
    ushort csum = icmpv6Checksum(ip.srcAddr, ip.dstAddr, icmpSlice);
    icmpSlice[2] = cast(ubyte)(csum >> 8);
    icmpSlice[3] = cast(ubyte)(csum & 0xFF);
    return totalLen;
}

unittest
{
    NdpCache cache;
    ubyte[16] peerIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    ubyte[6] peerMac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    ubyte[6] outMac;
    bool needNs;

    // NONE -> INCOMPLETE on first TX
    assert(!cache.resolveForTx(peerIp, 100, outMac, needNs));
    assert(needNs);
    assert(cache.entries[cache.findSlot(peerIp)].state == NdpState.incomplete);

    // Solicited NA -> REACHABLE
    cache.onNeighborAdvert(peerIp, true, peerMac, true, true, false, 150);
    assert(cache.entries[cache.findSlot(peerIp)].state == NdpState.reachable);
    assert(cache.resolveForTx(peerIp, 200, outMac, needNs));
    assert(!needNs && outMac == peerMac);

    // Reachable timer expires -> STALE
    ubyte[16] pt;
    ubyte[6] pm;
    bool isMcast;
    assert(!cache.tick(150 + NDP_REACHABLE_TIME_MS, pt, pm, isMcast));
    assert(cache.entries[cache.findSlot(peerIp)].state == NdpState.stale);

    // TX while STALE -> DELAY (still sends immediately)
    assert(cache.resolveForTx(peerIp, 40_000, outMac, needNs));
    assert(!needNs && cache.entries[cache.findSlot(peerIp)].state == NdpState.delay);

    // DELAY expires -> PROBE with unicast NS
    assert(cache.tick(40_000 + NDP_DELAY_FIRST_PROBE_MS, pt, pm, isMcast));
    assert(!isMcast && pt == peerIp && pm == peerMac);
    assert(cache.entries[cache.findSlot(peerIp)].state == NdpState.probe);

    // Upper-layer confirmation -> REACHABLE
    cache.confirmReachable(peerIp, 46_000);
    assert(cache.entries[cache.findSlot(peerIp)].state == NdpState.reachable);
}
