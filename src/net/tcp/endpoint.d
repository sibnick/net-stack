/// Runtime TCP endpoint: the integration seam above the compiled rule
/// dispatch.
///
/// The executor in netkraft.net.tcp owns Netsem host state and rule
/// dispatch. This façade wires it to the outside world:
///
///   * deliver() encodes one wire packet as a pinned tcpSegment value
///     (spec/upstream/TCP1_netTypes.lem), pushes it onto the host
///     input queue, and runs one compiled deliver_in dispatch;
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

    /// Push one received segment onto the host input queue and run one
    /// compiled deliver_in dispatch over it (report: model.ruleId).
    /// `srcKnown` false encodes an unparseable (martian) source IP:
    /// is1 = None, which the compiled deliver_in_4 rule drops.
    bool deliver(bool srcKnown, uint srcIp, uint dstIp, const(TcpSegHeader) hdr)
    {
        Value ev = segmentEvent(srcKnown, srcIp, dstIp, hdr);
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

    private Value segmentEvent(bool srcKnown, uint srcIp, uint dstIp, const(TcpSegHeader) h)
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
        v[17] = model.mkList(null); // data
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
    assert(ep.deliver(false, 192, 10, hdr)); // is1 = None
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
    assert(!ep.deliver(true, 10, 10, hdr)); // deliver_in_4 guard fails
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
