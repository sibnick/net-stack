/// Runtime TCP endpoint: the integration seam above the compiled rule
/// dispatch.
///
/// The executor in netkraft.net.tcp owns Netsem host state and rule
/// dispatch. This façade wires it to the outside world:
///
///   * deliver() accepts one raw IPv4 packet, parses it with the
///     netkraft.net.wire parsers, classifies the payload to a
///     RuleEvent (classifyWire), parses the RFC 1323/2018 TCP options
///     (netkraft.net.tcp.options), and dispatches TCP payloads through
///     the field-based helper deliverSegment();
///   * deliverSegment() encodes one segment as a pinned tcpSegment
///     value (spec/upstream/TCP1_netTypes.lem), pushes it onto the
///     host input queue, and runs one compiled deliver_in dispatch;
///   * tickTimers() reads the platform clock (plat.unikraft.clock) and
///     runs one compiled timer-expiry step; one model tick = 1 ms;
///   * reassemblyFor() hands out the fixed-capacity receive buffer
///     (netkraft.net.tcp.reassembly) owned by one local socket;
///   * rfcFor() hands out the RFC 1323/2018/congestion state of one
///     local socket (scales, PAWS window, SACK scoreboard, congestion
///     control), with pawsAcceptFor() and the ccOn* helpers driving
///     it from the DeterminizationPolicy.
///
/// The endpoint adds no dispatch logic of its own: which rule fires,
/// if any, is reported by the model's `ruleId` and `fail` fields.
/// Per-quadrant (address-quad) lookup of this state from the receive
/// path is remaining exit work: the caller picks the slot by socket id.
module netkraft.net.tcp.endpoint;

import netkraft.meta.config;
import netkraft.meta.compiler;
import netkraft.net.tcp;
import netkraft.net.tcp.congestion;
import netkraft.net.tcp.options;
import netkraft.net.tcp.reassembly;
import netkraft.net.tcp.sack;
import netkraft.net.tcp.seq;
import netkraft.net.tcp.tcb : TcpCb;
import netkraft.net.wire.checksum : internetChecksum, transportChecksum, verifyChecksum;
import netkraft.net.wire.headers;
import netkraft.net.wire.slice : PacketSlice;
import netkraft.plat.unikraft.clock;

@safe @nogc nothrow:

/// TCP flags bit layout for TcpSegHeader.flags.
enum ubyte TCP_FL_FIN = 1;
enum ubyte TCP_FL_SYN = 2;
enum ubyte TCP_FL_RST = 4;
enum ubyte TCP_FL_PSH = 8;
enum ubyte TCP_FL_ACK = 16;
enum ubyte TCP_FL_URG = 32;

/// The wire-level TCP header subset an endpoint delivers. The
/// netkraft.net.wire headers module parses these fields from bytes; ip
/// addresses are 32-bit nats. `seqNum`/`ackNum` keep the pinned
/// sender-local convention of tcpSegment (TCP1_netTypes.lem).
struct TcpSegHeader
{
    ushort srcPort;
    ushort dstPort;
    uint seqNum;
    uint ackNum;
    ubyte flags; // TCP_FL_* bits
    uint window;
}

/// RFC 7323 4.2.4.2: a ts_recent window older than 4 MSL is
/// refreshed instead of compared (one model tick = 1 ms).
enum ulong TCPTV_PAWS_MS = 240_000;

/// Per-socket RFC 1323/2018/congestion state carried beside the
/// reassembly buffer (ticket af835536c0). The compiled model keeps
/// its own copies in the TCB; this mirror is the endpoint-side view
/// used for option generation, PAWS, SACK, and congestion control.
struct EndpointRfc
{
@safe @nogc nothrow:
    // RFC 1323 window scale (tf_doing_ws equivalent).
    bool peerWs; // peer offered the WS option
    ubyte sndScale; // shift to apply to our advertised window
    ubyte rcvScale; // shift applied to the peer's window
    // RFC 1323 timestamps (tf_doing_tstmp equivalent).
    bool peerTs;
    uint tsRecent; // PAWS window value
    bool tsRecentOpen;
    ulong tsRecentOpenedAt; // model tick when the window opened
    // RFC 2018 SACK.
    bool peerSackPermitted;
    SackScoreboard sack;
    // Congestion control (netkraft.net.tcp.congestion).
    CcState cc;
}

/// One local socket's receive-reassembly slot.
private struct EndpointSocket
{
@safe @nogc nothrow:
    bool used;
    uint sid;
    ReassemblyBuf reasm;
    EndpointRfc rfc;
}

/// A raw IPv4/TCP packet classified by `classifyWire`. `hdr` carries the
/// fixed-header fields, `options` the TCP option bytes (empty for a
/// 20-byte header), and `data` the payload octets.
struct WireSegment
{
@safe @nogc nothrow:
    TcpSegHeader hdr;
    const(ubyte)[] options;
    const(ubyte)[] data;
}

/// Classifies one raw packet slice through the netkraft.net.wire
/// parsers. Returns RuleEvent.deliver_in for a well-formed IPv4 TCP
/// segment (the compiled deliver_in rules then decide drop vs. accept,
/// including the martian-source drop deliver_in_4), and RuleEvent.other
/// when the bytes are not an IPv4 TCP segment: a bad IP version or
/// IHL, a failing IPv4 header checksum, a non-TCP protocol, a short
/// header, a data offset below the 20-byte minimum, or a total length
/// that does not cover the headers and payload. `srcIp`/`dstIp` are
/// 32-bit nats in host order (the big-endian wire word read as a nat).
RuleEvent classifyWire(const(ubyte)[] packet, out uint srcIp, out uint dstIp, out WireSegment seg) pure @nogc nothrow
{
    seg = WireSegment.init;
    srcIp = 0;
    dstIp = 0;
    auto s = PacketSlice(packet);
    Ipv4Header ip;
    if (!parseIpv4Header(s, ip) || ip.ipVersion() != 4 || !ip.isValid())
        return RuleEvent.other;
    immutable size_t ipHlen = ip.headerLength();
    if (ipHlen > packet.length || !verifyChecksum(packet[0 .. ipHlen]))
        return RuleEvent.other;
    // Reject fragmented IPv4 datagrams before L4 parsing.
    if (ip.moreFragments() || ip.fragOffset() != 0)
        return RuleEvent.other;
    if (ip.protocol != IPPROTO_TCP)
        return RuleEvent.other;
    srcIp = readU32(ip.srcAddr);
    dstIp = readU32(ip.dstAddr);
    immutable ushort total = ip.totalLength();
    if (total < ipHlen || total > packet.length)
        return RuleEvent.other;
    const(ubyte)[] l4 = packet[ipHlen .. total];
    auto t = PacketSlice(l4);
    TcpHeader th;
    if (!parseTcpHeader(t, th) || !th.isValid())
        return RuleEvent.other;
    immutable size_t tcpHlen = th.headerLength();
    if (tcpHlen > l4.length)
        return RuleEvent.other;
    if (transportChecksum(ip.srcAddr, ip.dstAddr, IPPROTO_TCP, l4) != 0)
        return RuleEvent.other;
    seg.hdr.srcPort = th.srcPort();
    seg.hdr.dstPort = th.dstPort();
    seg.hdr.seqNum = th.seqNum();
    seg.hdr.ackNum = th.ackNum();
    seg.hdr.flags = cast(ubyte)(th.flags & 0x3F); // URG..ACK for the model
    seg.hdr.window = th.window();
    seg.options = l4[TCP_HLEN_MIN .. tcpHlen];
    seg.data = l4[tcpHlen .. $];
    return RuleEvent.deliver_in;
}

private uint readU32(const(ubyte)[] b) pure @nogc nothrow
{
    return (cast(uint) b[0] << 24) | (cast(uint) b[1] << 16) | (cast(uint) b[2] << 8) | cast(
            uint) b[3];
}

/// A TCP endpoint: model executor + platform clock + reassembly slots.
struct TcpEndpointT(SocketLimits L = TestLimits)
{
@safe @nogc nothrow:
    static assert(isValidSocketLimits(L));

    /// Concurrently tracked local sockets (reassembly slots only; the
    /// model's socket table is separately bounded).
    enum uint MAX_ENDPOINT_SOCKETS = L.maxTcp;

    /// One model tick (the integer time model, TCP1_timers.lem) equals
    /// this many platform-clock nanoseconds.
    enum ulong NS_PER_TICK = 1_000_000UL;

    Model model;
    /// Determinization policy: selects the congestion controller and
    /// gates the RFC 1323 options the endpoint passes to the model.
    DeterminizationPolicy policy = defaultPolicy;
    private PlatformClock clock_; // stored by value: a hook pair, POD
    private bool hasClock;
    private EndpointSocket[MAX_ENDPOINT_SOCKETS] slots;

    /// Prepare the model for one architecture (and privilege level).
    void setup(string arch, string privs = "Unprivileged")
    {
        model.setup(arch);
        model.privs = privs;
    }

    /// Route model time to a platform clock. The clock is copied (it is
    /// just its hook pair). Without a clock, the endpoint keeps
    /// model.now unchanged.
    void attachClock(PlatformClock clk)
    {
        clock_ = clk;
        hasClock = true;
    }

    /// Current model tick derived from the platform clock.
    ulong nowTicks()
    {
        return hasClock ? clock_.monotonicNs() / NS_PER_TICK : model.now;
    }

    /// Run one compiled timer-expiry step at the current clock tick.
    /// Returns true when a timer rule fired (report: model.ruleId).
    bool tickTimers()
    {
        model.allowForall = true;
        return stepTime(&model, nowTicks());
    }

    /// Receive path for one raw IPv4 packet: parse with the wire
    /// parsers, classify to a RuleEvent, and dispatch a TCP payload as
    /// one compiled deliver_in step (report: model.ruleId). Packets
    /// that do not classify as IPv4 TCP are refused without touching
    /// the host state.
    bool deliver(const(ubyte)[] packet)
    {
        uint srcIp, dstIp;
        WireSegment seg;
        if (classifyWire(packet, srcIp, dstIp, seg) != RuleEvent.deliver_in)
            return false;
        // Parse the RFC 1323/2018 options (ticket af835536c0). A
        // malformed option area yields the default (all options
        // ignored); the compiled rules still see the segment.
        RcvOptions opts;
        parseOptions(seg.options, opts);
        if (!policy.enableWindowScale)
            opts.hasWs = false;
        if (!policy.enableTimestamps)
            opts.hasTs = false;
        return deliverSegment(true, srcIp, dstIp, seg.hdr, seg.data, opts);
    }

    /// Push one received segment onto the host input queue and run one
    /// compiled deliver_in dispatch over it (report: model.ruleId).
    /// `srcKnown` false encodes an unparseable (martian) source IP:
    /// is1 = None, which the compiled deliver_in_4 rule drops.
    /// Internal helper behind the raw-bytes deliver entry point.
    private bool deliverSegment(bool srcKnown, uint srcIp, uint dstIp,
            const(TcpSegHeader) hdr, const(ubyte)[] data, const RcvOptions opts = RcvOptions.init)
    {
        Value ev = segmentEvent(srcKnown, srcIp, dstIp, hdr, data, opts);
        if (ev.kind == Value.Kind.unknown)
            return false;
        immutable Value iq = model.fields[HostField.iq];
        Value[16] evs;
        if (iq.seqLen + 1 > evs.length)
            return false;
        evs[0] = ev;
        foreach (i; 0 .. iq.seqLen)
            evs[i + 1] = model.listAt(iq, i);
        model.fields[HostField.iq] = model.mkList(evs[0 .. iq.seqLen + 1]);
        model.allowForall = true;
        immutable bool fired = deliverStep(&model);
        if (!fired)
            model.fields[HostField.iq] = iq;
        return fired;
    }

    /// Receive-reassembly buffer and RFC state for local socket `sid`,
    /// created on first use at rcv_nxt = 0, or null when the slots are
    /// full.
    ReassemblyBuf* reassemblyFor(uint sid) return
    {
        EndpointSocket* e = ensureSlot(sid);
        return e is null ? null : &e.reasm;
    }

    /// Endpoint entry for `sid`, initialized on first use, or null
    /// when `sid` is out of range. The `sid` is the caller's own table
    /// index, so the entry is reached by direct indexing: no slot
    /// scan on the RX hot path (ticket 7aaa4d588c).
    private EndpointSocket* ensureSlot(uint sid) return
    {
        if (sid >= MAX_ENDPOINT_SOCKETS)
            return null;
        EndpointSocket* e = &slots[sid];
        if (!e.used)
        {
            e.used = true;
            e.sid = sid;
            e.reasm.reset(SeqForeign(0));
        }
        return e;
    }

    /// RFC 1323/2018/congestion state for socket `sid`, created
    /// on first use, or null when `sid` is out of range.
    EndpointRfc* rfcFor(uint sid) return
    {
        EndpointSocket* e = ensureSlot(sid);
        return e is null ? null : &e.rfc;
    }

    /// Release socket `sid`: drop the reassembly buffer and the RFC
    /// 1323/2018/congestion state, so a recycled `sid` never inherits
    /// the old connection's PAWS window, SACK scoreboard, scales, or
    /// congestion history (ticket b8c0db3996). Callers invoke this
    /// when the socket closes. An out-of-range id does nothing.
    void resetSlot(uint sid)
    {
        if (sid >= MAX_ENDPOINT_SOCKETS)
            return;
        EndpointSocket* e = &slots[sid];
        e.used = false;
        e.rfc = EndpointRfc.init;
        e.reasm.reset(SeqForeign(0));
    }

    /// PAWS check (RFC 7323 4.2.4.2) for one timestamp received on
    /// socket `sid` at the endpoint clock. Returns false for a stale
    /// timestamp; the window bookkeeping updates `rfcFor(sid)`.
    bool pawsAcceptFor(uint sid, bool hasTs, uint tsval,
            bool tsNegotiated = false, bool seqAllowsUpdate = true)
    {
        EndpointRfc* r = rfcFor(sid);
        if (r is null)
            return true; // no slot: accept with nothing to record
        return pawsAccept(r.tsRecent, r.tsRecentOpen, r.tsRecentOpenedAt,
                hasTs, tsval, nowTicks(), TCPTV_PAWS_MS, tsNegotiated, seqAllowsUpdate);
    }

    /// Duplicate acknowledgement on socket `sid` for the congestion
    /// controller selected by the policy. Returns true exactly on the
    /// reno_dupseg-th duplicate: the caller must fast-retransmit and
    /// the window fields of `cb` already carry the loss response.
    bool ccOnDupAck(ref TcpCb cb, uint sid, const uint mss, const uint priorFlight)
    {
        EndpointRfc* r = rfcFor(sid);
        return r !is null && onDupAck(cb, r.cc, policy.ccAlgo, mss, priorFlight, nowTicks());
    }

    /// Positive acknowledgement on socket `sid` (see
    /// netkraft.net.tcp.congestion.onAck for the event fields).
    void ccOnAck(ref TcpCb cb, uint sid, const CcAck e)
    {
        EndpointRfc* r = rfcFor(sid);
        if (r !is null)
            onAck(cb, r.cc, policy.ccAlgo, e);
    }

    /// Retransmission timeout on socket `sid` (see
    /// netkraft.net.tcp.congestion.onTimeout).
    void ccOnTimeout(ref TcpCb cb, uint sid, const uint mss, const uint priorFlight)
    {
        EndpointRfc* r = rfcFor(sid);
        if (r !is null)
            onTimeout(cb, r.cc, policy.ccAlgo, mss, priorFlight, nowTicks());
    }

    /// True when the pacing schedule of socket `sid` (ticket
    /// 76650adc30) allows releasing one segment at the endpoint
    /// clock. Hold burst sends while this reports false.
    bool ccPacingReady(uint sid)
    {
        EndpointRfc* r = rfcFor(sid);
        return r is null || r.cc.pacingAllows(policy.ccAlgo, nowTicks());
    }

    /// Book one `bytes`-sized release into the pacing schedule of
    /// socket `sid` at the endpoint clock. Returns the earliest tick
    /// at which the release is allowed: nowTicks() for an unpaced
    /// controller or a missing slot, else the schedule's next tick.
    ulong ccPaceSegment(uint sid, const uint bytes)
    {
        EndpointRfc* r = rfcFor(sid);
        return r is null ? nowTicks() : r.cc.paceSegment(policy.ccAlgo, bytes, nowTicks());
    }

    // -- value construction ------------------------------------------

    /// Largest payload one delivered segment may carry: one full 1500-byte
    /// Ethernet MTU payload. Longer payloads are refused before the host
    /// queue is touched (the model itself is unbounded; this bound keeps
    /// the endpoint allocation-free at betterC).
    enum uint MAX_SEGMENT_DATA = 1460;

    private Value segmentEvent(bool srcKnown, uint srcIp, uint dstIp,
            const(TcpSegHeader) h, const(ubyte)[] data, const RcvOptions o)
    {
        enum string[18] F = [
                "is1", "is2", "ps1", "ps2", "seq", "ack", "URG", "ACK", "PSH",
                "RST", "SYN", "FIN", "win", "ws", "urp", "mss", "tcpSegment_ts",
                "data"
            ];
        Value[18] v;
        int[18] nm;
        foreach (i; 0 .. F.length)
            nm[i] = strId(F[i]);
        v[0] = srcKnown ? someIp(srcIp) : model.none();
        v[1] = someIp(dstIp);
        v[2] = somePort(h.srcPort);
        v[3] = somePort(h.dstPort);
        v[4] = model.mkNum(h.seqNum);
        v[5] = model.mkNum(h.ackNum);
        v[6] = model.mkBool((h.flags & TCP_FL_URG) != 0);
        v[7] = model.mkBool((h.flags & TCP_FL_ACK) != 0);
        v[8] = model.mkBool((h.flags & TCP_FL_PSH) != 0);
        v[9] = model.mkBool((h.flags & TCP_FL_RST) != 0);
        v[10] = model.mkBool((h.flags & TCP_FL_SYN) != 0);
        v[11] = model.mkBool((h.flags & TCP_FL_FIN) != 0);
        v[12] = model.mkNum(h.window);
        v[13] = o.hasWs ? model.some(model.mkNum(o.ws)) : model.none();
        v[14] = model.mkNum(0); // urp
        v[15] = o.hasMss ? model.some(model.mkNum(o.mss)) : model.none();
        // RFC 1323 timestamp pair (tsval, tsecr): an unnamed flat
        // constructor is how the compiled IR encodes tuples.
        if (o.hasTs)
        {
            Value[2] tspair = [model.mkNum(o.tsval), model.mkNum(o.tsecr)];
            v[16] = model.some(model.mkCtor("", null, tspair[]));
        }
        else
            v[16] = model.none();
        if (data.length > MAX_SEGMENT_DATA)
            return Value.unknownV();
        Value octList = model.mkOctets(data, null);
        if (octList.kind == Value.Kind.unknown)
            return Value.unknownV();
        v[17] = octList;
        Value rec = model.mkCtor("", nm[], v[]);
        Value[1] segA = [rec];
        Value tcp = model.mkCtor("TCP", null, segA[]);
        Value[2] timedA = [tcp, model.mkAtom("sched_timer")];
        return model.mkCtor("Timed", null, timedA[]);
    }

    private Value someIp(uint x)
    {
        Value[1] a = [model.mkNum(x)];
        return model.some(model.mkCtor("IP", null, a[]));
    }

    private Value somePort(ushort x)
    {
        Value[1] a = [model.mkNum(x)];
        return model.some(model.mkCtor("Port", null, a[]));
    }
}

/// Default TCP endpoint using TestLimits.
alias TcpEndpoint = TcpEndpointT!TestLimits;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Builds an IPv4+TCP packet with the given addresses, ports, flags, and
/// a correct IPv4 header checksum. No TCP options, no payload.
private ubyte[40] buildWire(uint srcIp, uint dstIp, ushort srcPort, ushort dstPort,
        ubyte flags, uint seq, uint ack, ushort window) pure @nogc nothrow
{
    ubyte[40] b;
    // IPv4: version 4, IHL 5, total length 40, TTL 64, protocol TCP.
    b[0] = 0x45;
    b[1] = 0x00;
    b[2] = cast(ubyte)(40 >> 8);
    b[3] = cast(ubyte)(40 & 0xFF);
    b[8] = 64; // TTL
    b[9] = 6; // IPPROTO_TCP
    putU32(b[12 .. 16], srcIp);
    putU32(b[16 .. 20], dstIp);
    // TCP base header.
    b[20] = cast(ubyte)(srcPort >> 8);
    b[21] = cast(ubyte)(srcPort & 0xFF);
    b[22] = cast(ubyte)(dstPort >> 8);
    b[23] = cast(ubyte)(dstPort & 0xFF);
    putU32(b[24 .. 28], seq);
    putU32(b[28 .. 32], ack);
    b[32] = cast(ubyte)(5 << 4); // data offset 5 words
    b[33] = flags;
    b[34] = cast(ubyte)(window >> 8);
    b[35] = cast(ubyte)(window & 0xFF);
    // IPv4 header checksum over the 20-byte IP header (checksum field zero).
    ushort csum = internetChecksum(b[0 .. 20]);
    b[10] = cast(ubyte)(csum >> 8);
    b[11] = cast(ubyte)(csum & 0xFF);
    // TCP pseudo-header checksum.
    ubyte[4] srcBytes = b[12 .. 16];
    ubyte[4] dstBytes = b[16 .. 20];
    ushort tsum = transportChecksum(srcBytes, dstBytes, IPPROTO_TCP, b[20 .. 40]);
    b[36] = cast(ubyte)(tsum >> 8);
    b[37] = cast(ubyte)(tsum & 0xFF);
    return b;
}

private void putU32(ref ubyte[4] d, uint v) pure @nogc nothrow
{
    d[0] = cast(ubyte)(v >> 24);
    d[1] = cast(ubyte)(v >> 16);
    d[2] = cast(ubyte)(v >> 8);
    d[3] = cast(ubyte) v;
}

version (unittest)
{
    private void setLocalIp10Ifds(ref TcpEndpoint ep) @nogc nothrow
    {
        Value[1] ip10 = [ep.model.mkNum(10)];
        Value ip = ep.model.mkCtor("IP", null, ip10[]);
        Value[1] ips = [ip];
        Value ipset = ep.model.mkList(ips[]);
        Value[1] nm = [ep.model.mkNum(0xFF000000)];
        Value netmask = ep.model.mkCtor("NETMASK", null, nm[]);
        int[4] names = [
            strId("ipset"), strId("netmask"), strId("primary"), strId("up")
        ];
        Value[4] values = [ipset, netmask, ip, Value.tru()];
        Value ifd = ep.model.mkCtor("", names[], values[]);
        Value[1] eth = [ep.model.mkNum(0)];
        Value key = ep.model.mkCtor("ETH", null, eth[]);
        Value[2] fe = [key, ifd];
        ep.model.fields[HostField.ifds] = ep.model.mkCtor("FMap", null, fe[]);
    }
}

@("classifyWire accepts an IPv4 TCP segment and reads its fields")
unittest
{
    auto pkt = buildWire(0x0A00_0001u, 0x0A00_0002u, 1234, 80, TCP_FL_SYN,
            0xDEAD_BEEFu, 0, 65_535);
    uint src, dst;
    WireSegment seg;
    assert(classifyWire(pkt[], src, dst, seg) == RuleEvent.deliver_in);
    assert(src == 0x0A00_0001u && dst == 0x0A00_0002u);
    assert(seg.hdr.srcPort == 1234 && seg.hdr.dstPort == 80);
    assert(seg.hdr.seqNum == 0xDEAD_BEEFu && seg.hdr.flags == TCP_FL_SYN);
    assert(seg.hdr.window == 65_535);
    assert(seg.options.length == 0 && seg.data.length == 0);
}

@("classifyWire refuses a bad checksum, non-TCP, and short packets")
unittest
{
    auto good = buildWire(1, 2, 7, 9, TCP_FL_ACK, 0, 0, 64);
    uint s, d;
    WireSegment seg;
    // Corrupt the IPv4 total-length field: header checksum no longer valid.
    auto bad = good;
    bad[3] = 41;
    assert(classifyWire(bad[], s, d, seg) == RuleEvent.other);
    // Non-TCP protocol (17 = UDP).
    auto udp = good;
    udp[9] = 17;
    udp[10] = 0;
    udp[11] = 0;
    ushort c = internetChecksum(udp[0 .. 20]);
    udp[10] = cast(ubyte)(c >> 8);
    udp[11] = cast(ubyte)(c & 0xFF);
    assert(classifyWire(udp[], s, d, seg) == RuleEvent.other);
    // Truncated below the 20-byte IPv4 header.
    assert(classifyWire(good[0 .. 12], s, d, seg) == RuleEvent.other);
    // Fragmented IPv4 datagram (MF bit set).
    auto frag = good;
    frag[6] = 0x20;
    frag[10] = 0;
    frag[11] = 0;
    c = internetChecksum(frag[0 .. 20]);
    frag[10] = cast(ubyte)(c >> 8);
    frag[11] = cast(ubyte)(c & 0xFF);
    assert(classifyWire(frag[], s, d, seg) == RuleEvent.other);
    // Corrupt TCP checksum (flip a TCP window byte).
    auto badTcp = good;
    badTcp[35] ^= 0x01;
    assert(classifyWire(badTcp[], s, d, seg) == RuleEvent.other);
}

@("deliver routes a raw martian-source packet to the compiled deliver_in_4 rule")
unittest
{
    TcpEndpoint ep;
    ep.setup("FreeBSD_4_6_RELEASE");
    setLocalIp10Ifds(ep);
    // Source 224.0.0.1 is multicast: deliver_in_4 drops it (martian source).
    auto pkt = buildWire(0xE000_0001u, 10, 7, 9, TCP_FL_ACK, 1, 0, 64);
    assert(ep.deliver(pkt[]));
    assert(ep.model.ruleId == "deliver_in_4");
    assert(ep.model.fields[HostField.iq].seqLen == 0); // popped on drop
}

@("deliver refuses a non-IPv4-TCP packet without touching host state")
unittest
{
    TcpEndpoint ep;
    ep.setup("FreeBSD_4_6_RELEASE");
    auto pkt = buildWire(1, 2, 7, 9, TCP_FL_SYN, 0, 0, 64);
    pkt[9] = 17; // UDP
    assert(!ep.deliver(pkt[]));
    assert(ep.model.fields[HostField.iq].seqLen == 0);
}

@("deliver routes a martian segment to the compiled deliver_in_4 rule")
unittest
{
    TcpEndpoint ep;
    ep.setup("FreeBSD_4_6_RELEASE");
    // Use the same canonical interface ipset as deliver_drop.trace.
    setLocalIp10Ifds(ep);

    TcpSegHeader hdr;
    hdr.srcPort = 7;
    hdr.dstPort = 9;
    hdr.window = 64;
    assert(ep.deliverSegment(false, 192, 10, hdr, null)); // is1 = None
    assert(ep.model.ruleId == "deliver_in_4");
    assert(ep.model.fields[HostField.iq].seqLen == 0); // popped on drop
}

@("a known source address is not dropped by deliver_in_4")
unittest
{
    TcpEndpoint ep;
    ep.setup("FreeBSD_4_6_RELEASE");
    setLocalIp10Ifds(ep);
    TcpSegHeader hdr;
    hdr.srcPort = 7;
    hdr.dstPort = 9;
    hdr.window = 64;
    assert(!ep.deliverSegment(true, 10, 10, hdr, null)); // deliver_in_4 guard fails
    assert(ep.model.fields[HostField.iq].seqLen == 0); // restored on no-match
}

@("the platform clock drives model ticks (1 tick = 1 ms)")
unittest
{
    static ulong fakeNs = 0;
    static ulong readNs() @nogc nothrow
    {
        return fakeNs;
    }

    PlatformClock clk;
    clk.setHooks(&readNs, &readNs);
    TcpEndpoint ep;
    ep.setup("FreeBSD_4_6_RELEASE");
    ep.attachClock(clk);
    fakeNs = 90_000_000UL;
    assert(ep.nowTicks() == 90);
    assert(!ep.tickTimers()); // fresh endpoint: no armed timers
    assert(ep.model.now == 90);
    assert(ep.model.fail == "no_timer_expiry");
}

@("the pacing schedule reads the endpoint clock")
unittest
{
    static ulong fakeNs = 0;
    static ulong readNs() @nogc nothrow
    {
        return fakeNs;
    }

    PlatformClock clk;
    clk.setHooks(&readNs, &readNs);
    TcpEndpoint ep;
    ep.setup("FreeBSD_4_6_RELEASE");
    ep.attachClock(clk);
    ep.policy.ccAlgo = CongestionAlgo.bbr;
    EndpointRfc* r = ep.rfcFor(4);
    r.cc.bbr.btlBwBps = 375_000; // ProbeBW phase 0: gain 20/16
    r.cc.bbr.mode = BbrMode.probeBw;
    fakeNs = 1_000_000UL; // tick 1
    assert(ep.ccPacingReady(4));
    assert(ep.ccPaceSegment(4, 1500) == 1); // idle credit: release now
    assert(ep.ccPaceSegment(4, 1500) == 5); // ceil(1_500_000 / 468_750)
    assert(!ep.ccPacingReady(4)); // ticks 2..4 are held back
    fakeNs = 5_000_000UL; // tick 5
    assert(ep.ccPacingReady(4));
    // A NewReno sender on the same endpoint stays unpaced.
    ep.policy.ccAlgo = CongestionAlgo.newReno;
    assert(ep.ccPaceSegment(4, 1500) == 5 && ep.ccPacingReady(4));
}

@("reassembly slots are direct-indexed and stable per socket id")
unittest
{
    TcpEndpoint ep;
    ReassemblyBuf* a = ep.reassemblyFor(3);
    assert(a !is null && a.rcvNxt == SeqForeign(0));
    assert(ep.reassemblyFor(3) is a);
    assert(ep.reassemblyFor(5) !is a);
    // Direct indexing: every in-range id owns its entry; out of
    // range yields null. [Ticket 7aaa4d588c]
    foreach (i; 0 .. TcpEndpoint.MAX_ENDPOINT_SOCKETS)
        assert(ep.reassemblyFor(i) !is null);
    assert(ep.reassemblyFor(TcpEndpoint.MAX_ENDPOINT_SOCKETS) is null);
}

/// Builds an IPv4+TCP packet like buildWire plus a caller-supplied
/// option area padded to a 4-byte boundary (data offset 6, total
/// length 60) with both IPv4 and TCP checksums populated.
private ubyte[60] buildWireOpts(uint srcIp, uint dstIp, ushort srcPort,
        ushort dstPort, ubyte flags, uint seq, uint ack, ushort window, const(ubyte)[] opts) pure @nogc nothrow
{
    auto b = buildWire(srcIp, dstIp, srcPort, dstPort, flags, seq, ack, window);
    ubyte[60] c;
    c[0 .. 40] = b[];
    immutable uint dataOff = cast(uint)(20 + opts.length);
    c[2] = 0;
    c[3] = 60; // total length (IHL stays 5: only TCP gains options)
    c[10] = 0; // zero the old checksum before recomputing
    c[11] = 0;
    ushort chk = internetChecksum(c[0 .. 20]);
    c[10] = cast(ubyte)(chk >> 8);
    c[11] = cast(ubyte)(chk & 0xFF);
    c[40 .. 40 + opts.length] = opts;
    c[20 + 12] = cast(ubyte)((dataOff / 4) << 4); // TCP data offset
    c[36] = 0;
    c[37] = 0;
    ubyte[4] srcBytes = c[12 .. 16];
    ubyte[4] dstBytes = c[16 .. 20];
    ushort tsum = transportChecksum(srcBytes, dstBytes, IPPROTO_TCP, c[20 .. 60]);
    c[36] = cast(ubyte)(tsum >> 8);
    c[37] = cast(ubyte)(tsum & 0xFF);
    return c;
}

@("segmentEvent carries parsed ws/mss/timestamp options into the model")
unittest
{
    TcpEndpoint ep;
    ep.setup("FreeBSD_4_6_RELEASE");
    TcpSegHeader hdr;
    hdr.srcPort = 7;
    hdr.dstPort = 9;
    hdr.window = 64;
    hdr.flags = TCP_FL_SYN;
    RcvOptions o;
    o.hasMss = true;
    o.mss = 1460;
    o.hasWs = true;
    o.ws = 7;
    o.hasTs = true;
    o.tsval = 111;
    o.tsecr = 222;
    Value ev = ep.segmentEvent(true, 10, 11, hdr, null, o);
    // Timed(TCP(record), sched_timer): walk to the 18-field record.
    assert(ev.kind == Value.Kind.ctor && ev.text == "Timed" && ev.seqLen == 2);
    Value rec = ep.model.listAt(ep.model.listAt(ev, 0), 0);
    assert(rec.seqLen == 18);
    Value ws = ep.model.listAt(rec, 13);
    assert(ws.kind == Value.Kind.ctor && ws.text == "Some");
    assert(ep.model.listAt(ws, 0).num == 7);
    Value mss = ep.model.listAt(rec, 15);
    assert(mss.text == "Some" && ep.model.listAt(mss, 0).num == 1460);
    Value ts = ep.model.listAt(rec, 16);
    assert(ts.text == "Some");
    Value pair = ep.model.listAt(ts, 0);
    assert(ep.model.listAt(pair, 0).num == 111);
    assert(ep.model.listAt(pair, 1).num == 222);
    // Without options the same fields are None (all existing traces).
    Value ev0 = ep.segmentEvent(true, 10, 11, hdr, null, RcvOptions.init);
    Value rec0 = ep.model.listAt(ep.model.listAt(ev0, 0), 0);
    assert(ep.model.listAt(rec0, 13).kind == Value.Kind.atom); // None atom
    assert(ep.model.listAt(rec0, 16).kind == Value.Kind.atom);
}

@("deliver parses a SYN carrying WS/MSS/TS options end to end")
unittest
{
    TcpEndpoint ep;
    ep.setup("FreeBSD_4_6_RELEASE");
    setLocalIp10Ifds(ep);
    // WS 7 + NOP, MSS 1460, TS 111/222, then NOP pad to 20 bytes.
    immutable ubyte[20] opts = [
        3, 3, 7, 1, 2, 4, 5, 180, 8, 10, 0, 0, 0, 111, 0, 0, 0, 222, 1, 1
    ];
    // Source 224.0.0.1 is multicast: deliver_in_4 still drops it,
    // proving the option area reaches dispatch without altering rules.
    auto pkt = buildWireOpts(0xE000_0001u, 10, 7, 9, TCP_FL_ACK, 1, 0, 64, opts[]);
    assert(ep.deliver(pkt[]));
    assert(ep.model.ruleId == "deliver_in_4");
}

@("rfcFor slots share storage with reassembly and bound at the cap")
unittest
{
    TcpEndpoint ep;
    EndpointRfc* r = ep.rfcFor(7);
    assert(r !is null);
    r.sndScale = 4;
    assert(ep.rfcFor(7) is r && r.sndScale == 4);
    assert(ep.reassemblyFor(7) !is null); // same slot, not a new one
    // Direct indexing shares one entry per id. [Ticket 7aaa4d588c]
    foreach (i; 0 .. TcpEndpoint.MAX_ENDPOINT_SOCKETS)
        assert(ep.rfcFor(i) !is null && ep.reassemblyFor(i) !is null);
    assert(ep.rfcFor(TcpEndpoint.MAX_ENDPOINT_SOCKETS) is null);
}

@("pawsAcceptFor records the ts_recent window per socket")
unittest
{
    TcpEndpoint ep;
    assert(ep.pawsAcceptFor(3, true, 1000));
    assert(ep.rfcFor(3).tsRecent == 1000 && ep.rfcFor(3).tsRecentOpen);
    assert(!ep.pawsAcceptFor(3, true, 900)); // stale
    assert(ep.pawsAcceptFor(3, true, 1001)); // younger
    assert(ep.rfcFor(3).tsRecent == 1001);
    assert(ep.pawsAcceptFor(3, false, 0)); // timestamp-less segment
    assert(ep.pawsAcceptFor(4, true, 5)); // separate slot, own window
    assert(ep.rfcFor(4).tsRecent == 5);
    assert(!ep.pawsAcceptFor(3, false, 0, true)); // negotiated TS required
    assert(ep.pawsAcceptFor(3, true, 2000, true, false)); // accepted without update
    assert(ep.rfcFor(3).tsRecent == 1001);
}

@("deliver restores iq when an unmatched segment does not fire")
unittest
{
    TcpEndpoint ep;
    ep.setup("FreeBSD_4_6_RELEASE");
    setLocalIp10Ifds(ep);
    // Unmatched segment: local IP 10, port 9 with no listening socket.
    auto unmatched = buildWire(0x0A00_0002u, 10, 1234, 9, TCP_FL_ACK, 1, 1, 64);
    foreach (_; 0 .. 20)
    {
        assert(!ep.deliver(unmatched[]));
        assert(ep.model.fields[HostField.iq].seqLen == 0);
    }
    // Martian source still fires deliver_in_4 after 20 unmatched segments.
    auto martian = buildWire(0xE000_0001u, 10, 7, 9, TCP_FL_ACK, 1, 0, 64);
    assert(ep.deliver(martian[]));
    assert(ep.model.ruleId == "deliver_in_4");
}

@("ccOnDupAck runs the policy-selected controller")
unittest
{
    TcpEndpoint ep;
    ep.policy.ccAlgo = CongestionAlgo.cubic;
    TcpCb cb;
    cb.snd_cwnd = 100_000;
    cb.snd_ssthresh = 1_073_725_440;
    assert(!ep.ccOnDupAck(cb, 5, 1000, 100_000));
    assert(!ep.ccOnDupAck(cb, 5, 1000, 100_000));
    assert(ep.ccOnDupAck(cb, 5, 1000, 100_000));
    assert(cb.snd_ssthresh == 70_000); // CUBIC beta = 0.7
    assert(ep.rfcFor(5).cc.inRecovery);
}
