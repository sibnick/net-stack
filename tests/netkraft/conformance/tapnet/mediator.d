/// Frame mediator for the external wire harness (ticket 729b145583).
///
/// The mediator sits between the tap device and the stack. Every
/// inbound frame passes the parsed scenario rules before reaching the
/// stack; every outbound frame passes them before reaching the
/// device. Rules drop, delay, duplicate, mutate header fields, and
/// corrupt checksums. The mediator timestamps every frame it passes,
/// drops, or delays in a JSON Lines trace, and it owns the virtual
/// clock that releases delayed frames, so timer behavior stays
/// deterministic for the host suites.
///
/// The engine is transport-agnostic: it reads and writes whole
/// frames on one descriptor. The runner hands it the tap fd; the
/// self-test hands it a socketpair end, which makes the unit test
/// hermetic on loopback with no permission.
module netkraft.conformance.tapnet.mediator;

import netkraft.conformance.tapnet.scenario;
import netkraft.net.wire.checksum : icmpv6Checksum, internetChecksum,
    tcpChecksum, tcpv6Checksum, udpChecksum, udpv6Checksum;
import netkraft.plat.host.tuntap : readFrame, writeFrame;

@safe @nogc nothrow:

/// Ethernet frame cap with FCS space.
enum size_t MAX_FRAME = 1518;

/// Queued delayed frames and pending inbound copies a run may hold.
enum size_t MAX_DELAYED = 16;
enum size_t MAX_PENDING = 16;

/// One owned frame.
struct Frame
{
@safe @nogc nothrow:
    ubyte[MAX_FRAME] data;
    size_t len;

    const(ubyte)[] bytes() const pure return @nogc nothrow
    {
        return data[0 .. len];
    }
}

/// Parsed position of the fields the rules engine reads.
struct Meta
{
@safe @nogc nothrow:
    ushort ethType;
    ubyte proto; // IPv4 protocol / IPv6 final next header, or 0 for non-IP
    ubyte firstNextHdr; // IPv6 initial Next Header field
    ubyte[4] src;
    ubyte[4] dst;
    ubyte[16] src6;
    ubyte[16] dst6;
    ushort sport, dport;
    bool ip;
    bool ipv6;
    bool icmpv6;
    bool l4;
    size_t ipOff; // fixed ETH_HLEN
    size_t ihl;
    size_t extHdrLen;
    size_t l4Off;
    size_t l4Len;
}

private struct DelaySlot
{
@safe @nogc nothrow:
    bool used;
    Frame frame;
    ulong dueMs;
    bool toStack; // true: release into the inbound queue
}

/// The rules engine. The host loop advances setClock and flushDelays
/// around the ingest/tickTimers/step calls.
struct Mediator
{
@safe @nogc nothrow:
    int deviceFd = -1; // tap or socketpair end wired to the device side
    int traceFd = -1; // JSON Lines sink; -1 disables the trace
    Scenario scenario;
    ulong clockMs; // virtual clock, advanced by the host each loop
    size_t inFrames, outFrames, dropped, delayed, duplicated, mutated, corrupted;

private:
    DelaySlot[MAX_DELAYED] delayQ;
    Frame[MAX_PENDING] pendingIn;
    size_t pendingHead, pendingCount;
    size_t[MAX_RULES] hits; // per-rule match counts for nth selection

public:
    /// Wires the mediator. deviceFd must be nonblocking. traceFd may
    /// be -1. Rules carry no string values, so the Scenario copy is
    /// independent of the parsed text.
    bool setup(int deviceFd_, const ref Scenario sc, int traceFd_)
    {
        if (deviceFd_ < 0)
            return false;
        deviceFd = deviceFd_;
        scenario = sc;
        traceFd = traceFd_;
        return true;
    }

    /// Publishes the virtual clock to the mediator.
    void setClock(ulong ms) @nogc nothrow pure
    {
        clockMs = ms;
    }

    /// Releases every delayed frame whose due time has reached the
    /// clock. Inbound releases join the pending queue; outbound
    /// releases go straight to the device. Returns the count.
    size_t flushDelays()
    {
        size_t n;
        foreach (ref d; delayQ)
        {
            if (!d.used || clockMs < d.dueMs)
                continue;
            d.used = false;
            n += 1;
            if (d.toStack)
            {
                trace('i', "release", d.frame.len);
                pushPending(d.frame);
            }
            else
            {
                trace('o', "release", d.frame.len);
                writeFrame(deviceFd, d.frame.bytes());
            }
        }
        return n;
    }

    /// Produces the next frame for the stack, after inbound rules and
    /// the pending queue. Returns false when nothing is ready. A
    /// dropped frame returns false too; the caller keeps polling.
    bool nextInbound(ubyte[] buf, out size_t n)
    {
        if (pendingCount > 0)
        {
            Frame* f = &pendingIn[pendingHead];
            n = f.len < buf.length ? f.len : buf.length;
            buf[0 .. n] = f.bytes()[0 .. n];
            pendingHead = (pendingHead + 1) % MAX_PENDING;
            pendingCount -= 1;
            return true;
        }
        Frame f;
        ptrdiff_t got = readFrame(deviceFd, f.data[]);
        if (got <= 0)
            return false;
        if (cast(size_t) got > MAX_FRAME)
            return false; // oversized frame: leave it unprocessed
        f.len = cast(size_t) got;
        inFrames += 1;
        trace('i', "recv", f.len);
        if (!applyRules(f, true))
            return false; // dropped, delayed, or requeued as copies
        n = f.len < buf.length ? f.len : buf.length;
        buf[0 .. n] = f.bytes()[0 .. n];
        return true;
    }

    /// Pushes one stack-emitted frame through the outbound rules and
    /// the device. Delayed or dropped frames never reach the device
    /// now; duplicates add extra device writes.
    void sendOutbound(const(ubyte)[] frame)
    {
        if (frame.length == 0 || frame.length > MAX_FRAME)
            return;
        Frame f;
        f.len = frame.length;
        f.data[0 .. frame.length] = frame;
        outFrames += 1;
        trace('o', "emit", f.len);
        if (applyRules(f, false))
            toDevice(f);
    }

private:
    void toDevice(const ref Frame f)
    {
        trace('o', "pass", f.len);
        writeFrame(deviceFd, f.bytes());
    }

    void pushPending(const ref Frame f)
    {
        if (pendingCount >= MAX_PENDING)
        {
            dropped += 1;
            trace('i', "full", f.len);
            return;
        }
        immutable size_t slot = (pendingHead + pendingCount) % MAX_PENDING;
        pendingIn[slot] = f;
        pendingCount += 1;
    }

    /// Applies every matching rule of one direction in file order.
    /// Returns true when the (possibly edited) frame must continue to
    /// the peer. A drop, a delay, or a queue hand-off returns false;
    /// duplicate rules have already forwarded their extra copies.
    bool applyRules(ref Frame f, bool inbound)
    {
        Meta m;
        immutable bool parsed = frameMeta(f.bytes(), m);
        foreach (size_t idx; 0 .. scenario.count)
        {
            const Rule r = scenario.rules[idx];
            if (r.dir != RuleDir.both && (inbound ? r.dir != RuleDir.inbound
                    : r.dir != RuleDir.outbound))
                continue;
            if (!parsed || !matches(r, m))
                continue;
            hits[idx] += 1;
            if (r.nth != 0 && hits[idx] != r.nth)
                continue;
            final switch (r.action)
            {
            case RuleAction.drop:
                dropped += 1;
                trace(inbound ? 'i' : 'o', "drop", f.len);
                return false;
            case RuleAction.delay:
                if (!pushDelay(f, inbound, r.ms))
                {
                    // Queue full: pass the frame rather than lose it.
                    break;
                }
                delayed += 1;
                trace(inbound ? 'i' : 'o', "delay", f.len);
                return false;
            case RuleAction.duplicate:
                duplicated += 1;
                foreach (k; 1 .. r.times)
                {
                    trace(inbound ? 'i' : 'o', "dup", f.len);
                    if (inbound)
                        pushPending(f);
                    else
                        toDevice(f);
                }
                break;
            case RuleAction.mutate:
                if (editField(f, m, r.field, r.value))
                {
                    refixChecksums(f, m, r.field);
                    mutated += 1;
                    trace(inbound ? 'i' : 'o', "mutate", f.len);
                }
                break;
            case RuleAction.corrupt:
                if (corruptChecksum(f, m, r.field))
                {
                    corrupted += 1;
                    trace(inbound ? 'i' : 'o', "corrupt", f.len);
                }
                break;
            }
        }
        return true;
    }

    bool pushDelay(const ref Frame f, bool inbound, uint ms)
    {
        foreach (ref d; delayQ)
        {
            if (d.used)
                continue;
            d.used = true;
            d.frame = f;
            d.dueMs = clockMs + ms;
            d.toStack = inbound;
            return true;
        }
        return false;
    }

    static bool matches(const ref Rule r, const ref Meta m) pure @nogc nothrow
    {
        if (r.hasProto)
        {
            if (r.proto == 4) // ip-any (IPv4)
            {
                if (!m.ip)
                    return false;
            }
            else if (r.proto == 0x86DD) // ipv6-any
            {
                if (!m.ipv6)
                    return false;
            }
            else if (m.ip)
            {
                if (m.proto != r.proto)
                    return false;
            }
            else if (m.ipv6)
            {
                if (m.proto != r.proto && m.firstNextHdr != r.proto)
                    return false;
            }
            else if (m.ethType != r.proto)
                return false;
        }
        if (r.hasSrc && (!(m.ip || m.ethType == 0x0806) || m.src != r.srcIp))
            return false;
        if (r.hasDst && (!(m.ip || m.ethType == 0x0806) || m.dst != r.dstIp))
            return false;
        if (r.hasSrc6 && (!m.ipv6 || m.src6 != r.srcIp6))
            return false;
        if (r.hasDst6 && (!m.ipv6 || m.dst6 != r.dstIp6))
            return false;
        if (r.hasSport && (!m.l4 || m.sport != r.sport))
            return false;
        if (r.hasDport && (!m.l4 || m.dport != r.dport))
            return false;
        return true;
    }

    // -- field edits ----------------------------------------------------------

    /// Writes value into one named header field. Returns false when
    /// the frame carries no such field. Checksum repair is the
    /// caller's job (refixChecksums).
    package static bool editField(ref Frame f, const ref Meta m, RuleField field, uint value) pure
    {
        final switch (field)
        {
        case RuleField.none:
        case RuleField.ipChecksum:
        case RuleField.tcpChecksum:
        case RuleField.udpChecksum:
        case RuleField.icmpv6Checksum:
            return false; // checksums move only through corruptChecksum
        case RuleField.ipTtl:
            if (!m.ip)
                return false;
            f.data[m.ipOff + 8] = cast(ubyte) value;
            return true;
        case RuleField.ipId:
            if (!m.ip)
                return false;
            putBe16(f.data[m.ipOff + 4 .. m.ipOff + 6], cast(ushort) value);
            return true;
        case RuleField.ipFlags:
            if (!m.ip)
                return false; // flags live in the high 3 bits of the frag word
            immutable ushort frag = cast(ushort)(be16(f.data[m.ipOff + 6 .. m.ipOff + 8]) & 0x1FFF);
            putBe16(f.data[m.ipOff + 6 .. m.ipOff + 8], cast(ushort)(((value & 0x7) << 13) | frag));
            return true;
        case RuleField.tcpSeq:
            if (!m.l4 || m.proto != 6)
                return false;
            putBe32(f.data[m.l4Off + 4 .. m.l4Off + 8], value);
            return true;
        case RuleField.tcpAck:
            if (!m.l4 || m.proto != 6)
                return false;
            putBe32(f.data[m.l4Off + 8 .. m.l4Off + 12], value);
            return true;
        case RuleField.tcpFlags:
            if (!m.l4 || m.proto != 6)
                return false;
            f.data[m.l4Off + 13] = cast(ubyte) value;
            return true;
        case RuleField.tcpWindow:
            if (!m.l4 || m.proto != 6)
                return false;
            putBe16(f.data[m.l4Off + 14 .. m.l4Off + 16], cast(ushort) value);
            return true;
        case RuleField.tcpSport:
            if (!m.l4 || m.proto != 6)
                return false;
            putBe16(f.data[m.l4Off .. m.l4Off + 2], cast(ushort) value);
            return true;
        case RuleField.tcpDport:
            if (!m.l4 || m.proto != 6)
                return false;
            putBe16(f.data[m.l4Off + 2 .. m.l4Off + 4], cast(ushort) value);
            return true;
        case RuleField.udpSport:
            if (!m.l4 || m.proto != 17)
                return false;
            putBe16(f.data[m.l4Off .. m.l4Off + 2], cast(ushort) value);
            return true;
        case RuleField.udpDport:
            if (!m.l4 || m.proto != 17)
                return false;
            putBe16(f.data[m.l4Off + 2 .. m.l4Off + 4], cast(ushort) value);
            return true;
        case RuleField.udpLen:
            if (!m.l4 || m.proto != 17)
                return false;
            putBe16(f.data[m.l4Off + 4 .. m.l4Off + 6], cast(ushort) value);
            return true;
        case RuleField.ipv6HopLimit:
            if (!m.ipv6)
                return false;
            f.data[m.ipOff + 7] = cast(ubyte) value;
            return true;
        case RuleField.ipv6NextHeader:
            if (!m.ipv6)
                return false;
            f.data[m.ipOff + 6] = cast(ubyte) value;
            return true;
        case RuleField.ipv6TrafficClass:
            if (!m.ipv6)
                return false;
            f.data[m.ipOff] = cast(ubyte)((f.data[m.ipOff] & 0xF0) | ((value >> 4) & 0x0F));
            f.data[m.ipOff + 1] = cast(ubyte)((f.data[m.ipOff + 1] & 0x0F) | ((value & 0x0F) << 4));
            return true;
        case RuleField.ipv6ExtNextHeader:
            if (!m.ipv6 || m.extHdrLen < 8)
                return false;
            f.data[m.ipOff + 40] = cast(ubyte) value;
            return true;
        case RuleField.icmpv6Type:
            if (!m.ipv6 || !m.icmpv6 || m.l4Len < 8)
                return false;
            f.data[m.l4Off] = cast(ubyte) value;
            return true;
        case RuleField.icmpv6Code:
            if (!m.ipv6 || !m.icmpv6 || m.l4Len < 8)
                return false;
            f.data[m.l4Off + 1] = cast(ubyte) value;
            return true;
        }
    }

    /// Restores header and transport checksums after a field edit so
    /// the mutation stays the only observable change.
    package static void refixChecksums(ref Frame f, const ref Meta m, RuleField field)
    {
        immutable bool l4Dirty = m.l4 && (field == RuleField.tcpSeq || field == RuleField.tcpAck
                || field == RuleField.tcpFlags || field == RuleField.tcpWindow || field == RuleField.tcpSport
                || field == RuleField.tcpDport || field == RuleField.udpSport
                || field == RuleField.udpDport || field == RuleField.udpLen);
        if (m.ipv6)
        {
            immutable size_t end6 = m.l4Off + m.l4Len;
            if (l4Dirty && m.proto == 6 && m.l4Len >= 20 && end6 <= f.len)
            {
                ubyte[] seg = f.data[m.l4Off .. end6];
                putBe16(seg[16 .. 18], 0);
                putBe16(seg[16 .. 18], tcpv6Checksum(m.src6, m.dst6, seg));
            }
            else if (l4Dirty && m.proto == 17 && m.l4Len >= 8 && end6 <= f.len)
            {
                ubyte[] seg = f.data[m.l4Off .. end6];
                putBe16(seg[6 .. 8], 0);
                putBe16(seg[6 .. 8], udpv6Checksum(m.src6, m.dst6, seg));
            }
            else if ((field == RuleField.icmpv6Type || field == RuleField.icmpv6Code)
                    && m.icmpv6 && m.l4Len >= 8 && end6 <= f.len)
            {
                ubyte[] seg = f.data[m.l4Off .. end6];
                putBe16(seg[2 .. 4], 0);
                putBe16(seg[2 .. 4], icmpv6Checksum(m.src6, m.dst6, seg));
            }
            return;
        }
        if (!m.ip)
            return;
        immutable bool ipDirty = field == RuleField.ipTtl
            || field == RuleField.ipId || field == RuleField.ipFlags;
        ubyte[] ip = f.data[m.ipOff .. f.len];
        immutable ushort totalLen = be16(ip[2 .. 4]);
        if (ipDirty)
        {
            putBe16(ip[10 .. 12], 0);
            putBe16(ip[10 .. 12], internetChecksum(ip[0 .. m.ihl]));
            return; // header checksum only: transport bytes untouched
        }
        immutable size_t end = m.ipOff + totalLen;
        if (l4Dirty && m.proto == 6 && end >= m.l4Off + 20)
        {
            ubyte[] seg = f.data[m.l4Off .. end];
            putBe16(seg[16 .. 18], 0);
            putBe16(seg[16 .. 18], tcpChecksum(m.src, m.dst, seg));
        }
        else if (l4Dirty && m.proto == 17 && end >= m.l4Off + 8)
        {
            ubyte[] seg = f.data[m.l4Off .. end];
            putBe16(seg[6 .. 8], 0);
            putBe16(seg[6 .. 8], udpChecksum(m.src, m.dst, seg));
        }
    }

    /// Writes a checksum value that is never correct and never the
    /// TCP/UDP "checksum absent" zero.
    package static bool corruptChecksum(ref Frame f, const ref Meta m, RuleField field)
    {
        if (!m.ip && !m.ipv6)
            return false;
        immutable size_t end = m.l4Off + m.l4Len;
        final switch (field)
        {
        case RuleField.none:
        case RuleField.ipTtl:
        case RuleField.ipId:
        case RuleField.ipFlags:
        case RuleField.tcpSeq:
        case RuleField.tcpAck:
        case RuleField.tcpFlags:
        case RuleField.tcpWindow:
        case RuleField.tcpSport:
        case RuleField.tcpDport:
        case RuleField.udpSport:
        case RuleField.udpDport:
        case RuleField.udpLen:
        case RuleField.ipv6HopLimit:
        case RuleField.ipv6NextHeader:
        case RuleField.ipv6TrafficClass:
        case RuleField.ipv6ExtNextHeader:
        case RuleField.icmpv6Type:
        case RuleField.icmpv6Code:
            return false; // corrupt only selects checksum fields
        case RuleField.ipChecksum:
            if (!m.ip)
                return false;
            ubyte[] ip = f.data[m.ipOff .. f.len];
            putBe16(ip[10 .. 12], 0);
            immutable ushort want = internetChecksum(ip[0 .. m.ihl]);
            putBe16(ip[10 .. 12], wrongChecksum(want));
            return true;
        case RuleField.tcpChecksum:
            if (!m.l4 || m.proto != 6 || m.l4Len < 20 || end > f.len)
                return false;
            ubyte[] tseg = f.data[m.l4Off .. end];
            putBe16(tseg[16 .. 18], 0);
            immutable ushort twant = m.ipv6
                ? tcpv6Checksum(m.src6, m.dst6, tseg)
                : tcpChecksum(m.src, m.dst, tseg);
            putBe16(tseg[16 .. 18], wrongChecksum(twant));
            return true;
        case RuleField.udpChecksum:
            if (!m.l4 || m.proto != 17 || m.l4Len < 8 || end > f.len)
                return false;
            ubyte[] useg = f.data[m.l4Off .. end];
            putBe16(useg[6 .. 8], 0);
            immutable ushort uwant = m.ipv6
                ? udpv6Checksum(m.src6, m.dst6, useg)
                : udpChecksum(m.src, m.dst, useg);
            putBe16(useg[6 .. 8], wrongChecksum(uwant));
            return true;
        case RuleField.icmpv6Checksum:
            if (!m.ipv6 || !m.icmpv6 || m.l4Len < 8 || end > f.len)
                return false;
            ubyte[] iseg = f.data[m.l4Off .. end];
            putBe16(iseg[2 .. 4], 0);
            immutable ushort iwant = icmpv6Checksum(m.src6, m.dst6, iseg);
            putBe16(iseg[2 .. 4], wrongChecksum(iwant));
            return true;
        }
    }

    /// Writes a checksum value that never verifies and is never a
    /// stored zero. Flipping bits is unsafe: one's complement has the
    /// 0 / 0xFFFF alias, so the flip of one correct value is the
    /// other spelling of the same correct value. Adding one is never
    /// congruent to the correct value modulo 0xFFFE, except that
    /// 0xFFFF + 1 lands on zero; use one there.
    static ushort wrongChecksum(ushort correct) pure @nogc nothrow
    {
        immutable ushort bumped = cast(ushort)(correct + 1);
        if (bumped != 0)
            return bumped;
        return 1; // correct == 0xFFFF: zero would read as "absent"
    }

    // -- trace ----------------------------------------------------------------

    void trace(char dir, string action, size_t len)
    {
        if (traceFd < 0)
            return;
        ubyte[128] line;
        size_t n;
        line[n++] = '{';
        n = put(line, n, `"ts":`);
        n = putNum(line, n, clockMs);
        line[n++] = ',';
        n = put(line, n, `"dir":"`);
        line[n++] = cast(ubyte) dir;
        n = put(line, n, `","act":"`);
        n = put(line, n, action);
        n = put(line, n, `","len":`);
        n = putNum(line, n, len);
        n = put(line, n, "}\n");
        writeFrame(traceFd, line[0 .. n]);
    }
}

// -- frame parsing and byte helpers -------------------------------------------

/// Locates the fields the rules engine reads. Returns false for any
/// frame too short or malformed to inspect; such frames pass through
/// unmodified.
bool frameMeta(const(ubyte)[] f, out Meta m) pure @nogc nothrow
{
    m = Meta.init;
    if (f.length < 14)
        return false;
    m.ethType = be16(f[12 .. 14]);
    if (m.ethType == 0x0806) // ARP: sender/target act as src/dst
    {
        if (f.length < 42)
            return false;
        m.src = [f[28], f[29], f[30], f[31]];
        m.dst = [f[38], f[39], f[40], f[41]];
        return true;
    }
    if (m.ethType == 0x86DD)
    {
        if (f.length < 54)
            return false;
        if ((f[14] >> 4) != 6)
            return false;
        immutable size_t payloadLen = be16(f[18 .. 20]);
        if (54 + payloadLen > f.length)
            return false;
        m.ipv6 = true;
        m.ipOff = 14;
        m.firstNextHdr = f[14 + 6];
        m.src6 = f[22 .. 38];
        m.dst6 = f[38 .. 54];
        ubyte nh = m.firstNextHdr;
        size_t off = 54;
        size_t remaining = payloadLen;
        size_t extCount;
        while (extCount < 8 && (nh == 0 || nh == 43 || nh == 44 || nh == 60))
        {
            if (nh == 44)
            {
                if (remaining < 8)
                    break;
                nh = f[off];
                off += 8;
                remaining -= 8;
            }
            else
            {
                if (remaining < 8)
                    break;
                immutable size_t hdrLen = (cast(size_t) f[off + 1] + 1) * 8;
                if (hdrLen > remaining)
                    break;
                nh = f[off];
                off += hdrLen;
                remaining -= hdrLen;
            }
            extCount += 1;
        }
        m.extHdrLen = off - 54;
        m.proto = nh;
        m.l4Off = off;
        m.l4Len = remaining;
        if (m.proto == 6 && m.l4Len >= 20)
        {
            m.l4 = true;
            m.sport = be16(f[m.l4Off .. m.l4Off + 2]);
            m.dport = be16(f[m.l4Off + 2 .. m.l4Off + 4]);
        }
        else if (m.proto == 17 && m.l4Len >= 8)
        {
            m.l4 = true;
            m.sport = be16(f[m.l4Off .. m.l4Off + 2]);
            m.dport = be16(f[m.l4Off + 2 .. m.l4Off + 4]);
        }
        else if (m.proto == 58 && m.l4Len >= 8)
        {
            m.icmpv6 = true;
        }
        return true;
    }
    if (m.ethType != 0x0800)
        return true; // other EtherTypes can only match proto-any rules
    if (f.length < 34)
        return false;
    if ((f[14] >> 4) != 4)
        return false;
    m.ip = true;
    m.ipOff = 14;
    m.ihl = cast(size_t)(f[14] & 0xF) * 4;
    if (m.ihl < 20 || 14 + m.ihl > f.length)
    {
        m.ip = false;
        return false;
    }
    immutable totalLen = be16(f[16 .. 18]);
    if (14 + totalLen > f.length || totalLen < m.ihl)
        return false;
    m.proto = f[14 + 9];
    m.src = [f[26], f[27], f[28], f[29]];
    m.dst = [f[30], f[31], f[32], f[33]];
    m.l4Off = 14 + m.ihl;
    m.l4Len = 14 + totalLen - m.l4Off;
    if (m.proto == 6)
    {
        if (m.l4Len < 20)
            return true;
        m.l4 = true;
        m.sport = be16(f[m.l4Off .. m.l4Off + 2]);
        m.dport = be16(f[m.l4Off + 2 .. m.l4Off + 4]);
    }
    else if (m.proto == 17)
    {
        if (m.l4Len < 8)
            return true;
        m.l4 = true;
        m.sport = be16(f[m.l4Off .. m.l4Off + 2]);
        m.dport = be16(f[m.l4Off + 2 .. m.l4Off + 4]);
    }
    return true;
}

/// Big-endian load/store over slices (the wire helpers take fixed
/// arrays; frames are slices).
ushort be16(const(ubyte)[] b) pure @nogc nothrow
{
    return cast(ushort)((cast(ushort) b[0] << 8) | b[1]);
}

void putBe16(ubyte[] b, ushort v) pure @nogc nothrow
{
    b[0] = cast(ubyte)(v >> 8);
    b[1] = cast(ubyte)(v & 0xFF);
}

uint be32(const(ubyte)[] b) pure @nogc nothrow
{
    return (cast(uint) b[0] << 24) | (cast(uint) b[1] << 16) | (cast(uint) b[2] << 8) | b[3];
}

void putBe32(ubyte[] b, uint v) pure @nogc nothrow
{
    b[0] = cast(ubyte)(v >> 24);
    b[1] = cast(ubyte)((v >> 16) & 0xFF);
    b[2] = cast(ubyte)((v >> 8) & 0xFF);
    b[3] = cast(ubyte)(v & 0xFF);
}

private size_t put(ubyte[] buf, size_t at, const(char)[] s) pure @nogc nothrow
{
    foreach (k, c; s)
        buf[at + k] = cast(ubyte) c;
    return at + s.length;
}

private size_t putNum(ubyte[] buf, size_t at, ulong v) pure @nogc nothrow
{
    ubyte[24] tmp;
    size_t n = 0;
    do
    {
        tmp[n++] = cast(ubyte)('0' + (v % 10));
        v /= 10;
    }
    while (v > 0);
    while (n > 0)
        buf[at++] = tmp[--n];
    return at;
}

unittest
{
    // Byte helpers round-trip.
    ubyte[4] b4 = [1, 2, 3, 4];
    putBe32(b4[], 0xDEADBEEF);
    assert(be32(b4[]) == 0xDEADBEEF);
    putBe16(b4[0 .. 2], 0x1234);
    assert(be16(b4[0 .. 2]) == 0x1234);

    // wrongChecksum never returns the correct value, a 0/0xFFFF
    // alias of it, or a stored zero.
    static immutable ushort[] probe = [0, 1, 0xFFFF, 0x1234, 0xFFFE];
    foreach (v; probe)
    {
        immutable ushort w = Mediator.wrongChecksum(v);
        assert(w != v && w != 0, "wrong value differs");
        assert(!(v == 0 && w == 0xFFFF) && !(v == 0xFFFF && w == 0), "no one's-complement alias");
    }

    // frameMeta() on a hand-built ARP frame carries spa/tpa.
    Meta m;
    ubyte[42] arp = 0;
    arp[12] = 0x08;
    arp[13] = 0x06;
    arp[28] = 10;
    arp[29] = 88;
    arp[38] = 10;
    arp[39] = 88;
    arp[41] = 2;
    assert(frameMeta(arp[], m));
    assert(!m.ip && m.src[0] == 10 && m.src[1] == 88 && m.dst[3] == 2);

    // frameMeta() parses a minimal TCP frame.
    ubyte[54] tcp = 0;
    tcp[12] = 0x08;
    tcp[13] = 0x00;
    tcp[14] = 0x45;
    tcp[17] = 40; // total length 20+20
    tcp[14 + 9] = 6;
    tcp[34] = 0x15;
    tcp[35] = 0x38; // sport 5432 (0x1538)
    tcp[37] = 7; // dport 7
    assert(frameMeta(tcp[], m));
    assert(m.ip && m.l4 && m.proto == 6 && m.sport == 5432 && m.dport == 7);

    // corruptChecksum leaves a TCP checksum that fails the same
    // verification the stack applies (transportChecksum must be
    // nonzero with the stored value in place).
    import netkraft.net.wire.checksum : transportChecksum;

    Frame fr;
    fr.len = 54;
    fr.data[0 .. 54] = tcp;
    assert(frameMeta(fr.bytes(), m));
    assert(Mediator.corruptChecksum(fr, m, RuleField.tcpChecksum));
    assert(transportChecksum(m.src, m.dst, 6, fr.data[34 .. 54]) != 0);
}
