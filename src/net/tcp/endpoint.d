/// Runtime TCP endpoint: the integration seam above the compiled rule
/// dispatch.
///
/// The executor in netkraft.net.tcp owns Netsem host state and rule
/// dispatch. This façade wires it to the outside world:
///
///   * deliver() accepts one raw IPv4 packet, parses it with the
///     netkraft.net.wire parsers, classifies the payload to a
///     RuleEvent (classifyWire), and dispatches TCP payloads through
///     the field-based helper deliverSegment();
///   * deliverSegment() encodes one segment as a pinned tcpSegment
///     value (spec/upstream/TCP1_netTypes.lem), pushes it onto the
///     host input queue, and runs one compiled deliver_in dispatch;
///   * tickTimers() reads the platform clock (plat.unikraft.clock) and
///     runs one compiled timer-expiry step; one model tick = 1 ms;
///   * reassemblyFor() hands out the fixed-capacity receive buffer
///     (netkraft.net.tcp.reassembly) owned by one local socket.
///
/// The endpoint adds no dispatch logic of its own: which rule fires,
/// if any, is reported by the model's `ruleId` and `fail` fields.
module netkraft.net.tcp.endpoint;

import netkraft.meta.compiler;
import netkraft.net.tcp;
import netkraft.net.tcp.reassembly;
import netkraft.net.tcp.seq;
import net.wire.checksum : internetChecksum, verifyChecksum;
import net.wire.headers;
import net.wire.slice : PacketSlice;
import plat.unikraft.clock;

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

/// One local socket's receive-reassembly slot.
private struct EndpointSocket
{
@safe @nogc nothrow:
    bool used;
    uint sid;
    ReassemblyBuf reasm;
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
struct TcpEndpoint
{
@safe @nogc nothrow:
    /// Concurrently tracked local sockets (reassembly slots only; the
    /// model's socket table is separately bounded).
    enum uint MAX_ENDPOINT_SOCKETS = 8;

    /// One model tick (the integer time model, TCP1_timers.lem) equals
    /// this many platform-clock nanoseconds.
    enum ulong NS_PER_TICK = 1_000_000UL;

    Model model;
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
        return deliverSegment(true, srcIp, dstIp, seg.hdr, seg.data);
    }

    /// Push one received segment onto the host input queue and run one
    /// compiled deliver_in dispatch over it (report: model.ruleId).
    /// `srcKnown` false encodes an unparseable (martian) source IP:
    /// is1 = None, which the compiled deliver_in_4 rule drops.
    /// Internal helper behind the raw-bytes deliver entry point.
    private bool deliverSegment(bool srcKnown, uint srcIp, uint dstIp,
            const(TcpSegHeader) hdr, const(ubyte)[] data)
    {
        Value ev = segmentEvent(srcKnown, srcIp, dstIp, hdr, data);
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
        return deliverStep(&model);
    }

    /// Receive-reassembly buffer for local socket `sid`, created on
    /// first use at rcv_nxt = 0, or null when the slots are full.
    ReassemblyBuf* reassemblyFor(uint sid)
    {
        foreach (ref s; slots)
            if (s.used && s.sid == sid)
                return &s.reasm;
        foreach (ref s; slots)
            if (!s.used)
            {
                s.used = true;
                s.sid = sid;
                s.reasm.reset(SeqForeign(0));
                return &s.reasm;
            }
        return null;
    }

    // -- value construction ------------------------------------------

    /// Largest payload one delivered segment may carry: one full 1500-byte
    /// Ethernet MTU payload. Longer payloads are refused before the host
    /// queue is touched (the model itself is unbounded; this bound keeps
    /// the endpoint allocation-free at betterC).
    enum uint MAX_SEGMENT_DATA = 1460;

    private Value segmentEvent(bool srcKnown, uint srcIp, uint dstIp,
            const(TcpSegHeader) h, const(ubyte)[] data)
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
        v[13] = model.none(); // ws option
        v[14] = model.mkNum(0); // urp
        v[15] = model.none(); // mss option
        v[16] = model.none(); // RFC 1323 timestamp option pair
        if (data.length > MAX_SEGMENT_DATA)
            return Value.unknownV();
        Value[MAX_SEGMENT_DATA] octets;
        foreach (i, b; data)
            octets[i] = model.mkNum(b);
        v[17] = model.mkList(octets[0 .. data.length]);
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
    return b;
}

private void putU32(ref ubyte[4] d, uint v) pure @nogc nothrow
{
    d[0] = cast(ubyte)(v >> 24);
    d[1] = cast(ubyte)(v >> 16);
    d[2] = cast(ubyte)(v >> 8);
    d[3] = cast(ubyte) v;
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
}

@("deliver routes a raw martian-source packet to the compiled deliver_in_4 rule")
unittest
{
    TcpEndpoint ep;
    ep.setup("FreeBSD_4_6_RELEASE");
    Value[1] ip10 = [ep.model.mkNum(10)];
    Value[2] fe = [ep.model.mkCtor("IP", null, ip10[]), ep.model.none()];
    ep.model.fields[HostField.ifds] = ep.model.mkCtor("FMap", null, fe[]);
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
    // ifds: local IP 10 with no interface record, as in the pinned
    // deliver_drop trace.
    Value[1] ip10 = [ep.model.mkNum(10)];
    Value[2] fe = [ep.model.mkCtor("IP", null, ip10[]), ep.model.none()];
    ep.model.fields[HostField.ifds] = ep.model.mkCtor("FMap", null, fe[]);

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
    Value[1] ip10 = [ep.model.mkNum(10)];
    Value[2] fe = [ep.model.mkCtor("IP", null, ip10[]), ep.model.none()];
    ep.model.fields[HostField.ifds] = ep.model.mkCtor("FMap", null, fe[]);
    TcpSegHeader hdr;
    hdr.srcPort = 7;
    hdr.dstPort = 9;
    hdr.window = 64;
    assert(!ep.deliverSegment(true, 10, 10, hdr, null)); // deliver_in_4 guard fails
    assert(ep.model.fields[HostField.iq].seqLen == 1); // queue untouched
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

@("reassembly slots are stable per socket id")
unittest
{
    TcpEndpoint ep;
    ReassemblyBuf* a = ep.reassemblyFor(3);
    assert(a !is null && a.rcvNxt == SeqForeign(0));
    assert(ep.reassemblyFor(3) is a);
    assert(ep.reassemblyFor(5) !is a);
    TcpEndpoint full;
    foreach (i; 0 .. TcpEndpoint.MAX_ENDPOINT_SOCKETS)
        assert(full.reassemblyFor(i + 100) !is null);
    assert(full.reassemblyFor(999) is null); // slots full
}
