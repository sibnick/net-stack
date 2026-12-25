/// IPv6 interface address table, multicast membership, and Lem-synthesized DAD
/// (RFC 4862 / `Ticket d206f61bbb`).
module netkraft.net.ipv6.addr;

import netkraft.net.wire.addr : IpAddr, linkLocalFromMac;

@safe @nogc nothrow pure:

mixin(import("ipv6_synth_data.d"));

static assert(IPV6_SYNTH_ABI == 1, "ipv6_synth_data.d ABI mismatch");
static assert(DAD_NUM_STATES == 5);
static assert(DAD_NUM_EVENTS == 7);
static assert(DAD_NUM_ACTIONS == 6);

/// Maximum unicast IPv6 addresses assigned to one interface.
enum size_t IPV6_MAX_ADDRS = 8;

/// Default DAD retransmit interval (1000 ms, RFC 4861/4862 RetransTimer).
enum ulong DAD_RETRANS_MS = 1_000;

/// Default DupAddrDetectTransmits (RFC 4862 §5.1).
enum ubyte DAD_DEFAULT_TRANSMITS = 1;

/// All-nodes link-local multicast ff02::1.
static immutable ubyte[16] IPV6_ALL_NODES_MCAST = [
    0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
];

/// All-routers link-local multicast ff02::2.
static immutable ubyte[16] IPV6_ALL_ROUTERS_MCAST = [
    0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
];

/// DAD states mirroring `dad_state` in `spec/ipv6/IPv6_baseTypes.lem`.
enum DadState : ubyte
{
    unused = 0,
    tentative = 1,
    preferred = 2,
    deprecated_ = 3,
    duplicate = 4,
}

static assert(DadState.max + 1 == DAD_NUM_STATES);

/// DAD events mirroring `dad_event` in `spec/ipv6/IPv6_baseTypes.lem`.
enum DadEvent : ubyte
{
    assign = 0,
    retransMore = 1,
    retransDone = 2,
    rxNsCollision = 3,
    rxNaCollision = 4,
    preferredExpire = 5,
    validExpire = 6,
}

static assert(DadEvent.max + 1 == DAD_NUM_EVENTS);

/// DAD actions mirroring `dad_action` in `spec/ipv6/IPv6_baseTypes.lem`.
enum DadAction : ubyte
{
    none = 0,
    sendDadNs = 1,
    markPreferred = 2,
    markDuplicate = 3,
    markDeprecated = 4,
    removeAddr = 5,
}

static assert(DadAction.max + 1 == DAD_NUM_ACTIONS);

/// Outcome of one Lem-synthesized DAD state transition.
struct DadTransition
{
    DadState nextState;
    DadAction action;
    bool defined;
}

/// Evaluates one DAD transition from the Lem-synthesized `dad_step` table.
DadTransition dadStep(DadState cur, DadEvent ev)
{
    immutable size_t idx = cast(size_t) cur * DAD_NUM_EVENTS + cast(size_t) ev;
    return DadTransition(
        cast(DadState) DAD_NEXT_STATE[idx],
        cast(DadAction) DAD_ACTION[idx],
        DAD_DEFINED[idx]
    );
}

/// One IPv6 unicast address slot on an interface.
struct Ipv6AddrEntry
{
    ubyte[16] addr;
    ubyte prefixLen;
    DadState state;
    ubyte probesLeft;
    ulong timerMs;
}

/// Fixed-capacity IPv6 interface address and solicited-node multicast table.
struct Ipv6AddrTable
{
@safe @nogc nothrow pure:
    Ipv6AddrEntry[IPV6_MAX_ADDRS] slots;
    ulong dadRetransMs = DAD_RETRANS_MS;

    /// Assigns an IPv6 unicast address. When skipDad is true, the address becomes
    /// preferred immediately (useful for deterministic static/loopback config).
    /// When skipDad is false, the address enters DAD_TENTATIVE and sets needDadNs.
    bool assign(const ref ubyte[16] addr, ubyte prefixLen, ulong nowMs,
            bool skipDad, out bool needDadNs)
    {
        needDadNs = false;
        if (prefixLen > 128)
            return false;

        // Update existing slot if already assigned.
        foreach (ref s; slots)
        {
            if (s.state != DadState.unused && s.addr == addr)
            {
                s.prefixLen = prefixLen;
                if (skipDad && s.state == DadState.tentative)
                    s.state = DadState.preferred;
                return true;
            }
        }

        foreach (ref s; slots)
        {
            if (s.state != DadState.unused)
                continue;
            s.addr = addr;
            s.prefixLen = prefixLen;
            if (skipDad)
            {
                s.state = DadState.preferred;
                s.probesLeft = 0;
                s.timerMs = 0;
                return true;
            }
            immutable auto tr = dadStep(DadState.unused, DadEvent.assign);
            s.state = tr.nextState;
            s.probesLeft = DAD_DEFAULT_TRANSMITS > 0 ? cast(ubyte)(DAD_DEFAULT_TRANSMITS - 1) : 0;
            s.timerMs = nowMs + dadRetransMs;
            needDadNs = (tr.action == DadAction.sendDadNs);
            return true;
        }
        return false;
    }

    /// Assigns the EUI-64 link-local address derived from `mac`.
    bool assignLinkLocal(const ref ubyte[6] mac, ulong nowMs, bool skipDad, out bool needDadNs)
    {
        immutable IpAddr ll = linkLocalFromMac(mac);
        immutable ubyte[16] b = ll.asV6();
        return assign(b, 64, nowMs, skipDad, needDadNs);
    }

    /// True when `addr` is an active (preferred or deprecated) local unicast address.
    bool isLocalUnicast(const ref ubyte[16] addr) const
    {
        foreach (ref s; slots)
            if ((s.state == DadState.preferred || s.state == DadState.deprecated_)
                    && s.addr == addr)
                return true;
        return false;
    }

    /// True when `addr` is currently in DAD_TENTATIVE state.
    bool isTentative(const ref ubyte[16] addr) const
    {
        foreach (ref s; slots)
            if (s.state == DadState.tentative && s.addr == addr)
                return true;
        return false;
    }

    /// True when the interface should accept packets addressed to `dstAddr`
    /// (local unicast, all-nodes ff02::1, or solicited-node multicast of any local/tentative addr).
    bool isAcceptedDst(const ref ubyte[16] dstAddr) const
    {
        if (isLocalUnicast(dstAddr))
            return true;
        if (dstAddr == IPV6_ALL_NODES_MCAST)
            return true;
        // Check solicited-node multicast ff02::1:ff00:0000/104 (RFC 4291 §2.7.1)
        if (dstAddr[0] == 0xFF && dstAddr[1] == 0x02
                && dstAddr[2] == 0 && dstAddr[3] == 0 && dstAddr[4] == 0
                && dstAddr[5] == 0 && dstAddr[6] == 0 && dstAddr[7] == 0
                && dstAddr[8] == 0 && dstAddr[9] == 0 && dstAddr[10] == 0
                && dstAddr[11] == 0x01 && dstAddr[12] == 0xFF)
        {
            foreach (ref s; slots)
            {
                if (s.state == DadState.unused || s.state == DadState.duplicate)
                    continue;
                if (s.addr[13] == dstAddr[13] && s.addr[14] == dstAddr[14]
                        && s.addr[15] == dstAddr[15])
                    return true;
            }
        }
        return false;
    }

    /// Selects a preferred source address for `dstAddr` (link-local for link-local/ff02::,
    /// global preferred otherwise, falling back to any preferred address).
    bool selectSource(const ref ubyte[16] dstAddr, out ubyte[16] srcAddr) const
    {
        immutable bool wantLinkLocal = (dstAddr[0] == 0xFE && (dstAddr[1] & 0xC0) == 0x80)
            || (dstAddr[0] == 0xFF && (dstAddr[1] & 0x0F) == 0x02);

        bool foundFallback = false;
        ubyte[16] fallback;

        foreach (ref s; slots)
        {
            if (s.state != DadState.preferred)
                continue;
            immutable bool isLL = s.addr[0] == 0xFE && (s.addr[1] & 0xC0) == 0x80;
            if (isLL == wantLinkLocal)
            {
                srcAddr = s.addr;
                return true;
            }
            if (!foundFallback)
            {
                fallback = s.addr;
                foundFallback = true;
            }
        }
        if (foundFallback)
        {
            srcAddr = fallback;
            return true;
        }
        return false;
    }

    /// Handles a DAD collision (received NS or NA for a tentative address).
    /// Returns true if a tentative address transitioned to DAD_DUPLICATE.
    bool onDadCollision(const ref ubyte[16] targetAddr, bool isNa)
    {
        foreach (ref s; slots)
        {
            if (s.state == DadState.tentative && s.addr == targetAddr)
            {
                immutable auto ev = isNa ? DadEvent.rxNaCollision : DadEvent.rxNsCollision;
                immutable auto tr = dadStep(s.state, ev);
                s.state = tr.nextState;
                s.probesLeft = 0;
                s.timerMs = 0;
                return tr.action == DadAction.markDuplicate;
            }
        }
        return false;
    }

    /// Advances one due DAD timer at `nowMs`. Returns true if a DAD NS probe must be sent,
    /// placing the tentative target address in `probeTarget`.
    bool tickDad(ulong nowMs, out ubyte[16] probeTarget)
    {
        foreach (ref s; slots)
        {
            if (s.state != DadState.tentative || nowMs < s.timerMs)
                continue;
            if (s.probesLeft > 0)
            {
                immutable auto tr = dadStep(s.state, DadEvent.retransMore);
                s.state = tr.nextState;
                s.probesLeft -= 1;
                s.timerMs = nowMs + dadRetransMs;
                if (tr.action == DadAction.sendDadNs)
                {
                    probeTarget = s.addr;
                    return true;
                }
            }
            else
            {
                immutable auto tr = dadStep(s.state, DadEvent.retransDone);
                s.state = tr.nextState;
                s.timerMs = 0;
            }
        }
        return false;
    }
}

unittest
{
    Ipv6AddrTable tbl;
    immutable ubyte[6] mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    bool needNs;
    assert(tbl.assignLinkLocal(mac, 100, false, needNs));
    assert(needNs);

    immutable ubyte[16] ll = linkLocalFromMac(mac).asV6();
    assert(tbl.isTentative(ll));
    assert(!tbl.isLocalUnicast(ll));

    // Solicited-node multicast accepted while tentative
    immutable ubyte[16] snm = IpAddr.v6(ll).solicitedNodeMulticast().asV6();
    assert(tbl.isAcceptedDst(snm));

    // Advance DAD timer -> becomes preferred
    ubyte[16] probe;
    assert(!tbl.tickDad(1100, probe));
    assert(tbl.isLocalUnicast(ll));
    assert(!tbl.isTentative(ll));

    // Test DAD collision on a second address
    ubyte[16] g = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    assert(tbl.assign(g, 64, 2000, false, needNs));
    assert(needNs && tbl.isTentative(g));
    assert(tbl.onDadCollision(g, true));
    assert(!tbl.isTentative(g) && !tbl.isLocalUnicast(g));
}
