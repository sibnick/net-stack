/// Mediator self-test for the external wire harness (ticket
/// 729b145583). Wired into `make test` because the module lives under
/// tests/ and the combined test binary runs every unittest.
///
/// The fixture is hermetic and needs no permission: the tap fd is
/// replaced by one end of an AF_UNIX SOCK_DGRAM socketpair, which
/// preserves whole frames exactly like a TAP descriptor does. A
/// scripted peer writes Ethernet frames to the other end, the real
/// Ipv4Stack and SocketTable answer behind the mediator, and a fixed
/// virtual clock drives the mediator and tickTimers. The checks cover
/// every scenario action: pass, drop, delay with clock release,
/// duplicate, field mutate with checksum repair, and checksum
/// corruption, plus the JSON Lines trace and a full TCP echo
/// round-trip through the services.
module netkraft.conformance.tapnet.selftest;

import core.stdc.errno : errno, EINTR;
import core.sys.posix.sys.socket : socketpair, AF_UNIX, SOCK_DGRAM;
import core.sys.posix.unistd : pipe, read, write, close;
import netkraft.conformance.tapnet.mediator;
import netkraft.conformance.tapnet.scenario;
import netkraft.meta.config : TestLimits;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.ipv6.dispatch : Ipv6Config, Ipv6Stack;
import netkraft.net.ipv6.ndp : buildNdpNaFrame, buildNdpNsFrame;
import netkraft.net.tcp.endpoint : TcpEndpoint;
import netkraft.net.udp.endpoint : UdpEndpoint;
import netkraft.net.wire.checksum : icmpv6Checksum, internetChecksum,
    tcpChecksum, tcpv6Checksum, udpv6Checksum;
import netkraft.plat.host.apps;
import netkraft.plat.host.tuntap : setNonBlocking;
import netkraft.posix.socket;

@safe @nogc nothrow:

// Fixture addresses and hardware addresses. static immutable keeps
// them allocation-free in the @nogc builders.
private static immutable ubyte[4] STACK_IP = [10, 88, 0, 2];
private static immutable ubyte[6] STACK_MAC = [0x02, 0, 0, 0, 0, 2];
private static immutable ubyte[4] PEER_IP = [10, 88, 0, 1];
private static immutable ubyte[6] PEER_MAC = [0x02, 0, 0, 0, 0, 1];
private static immutable ubyte[16] STACK_IP6 = [
    0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
];
private static immutable ubyte[16] PEER_IP6 = [
    0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
];
private static immutable ubyte[6] BROADCAST = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
];
private enum ushort PEER_PORT = 54321;

// TCP flags, RFC 793.
private enum ubyte TCP_FIN = 0x01;
private enum ubyte TCP_SYN = 0x02;
private enum ubyte TCP_RST = 0x04;
private enum ubyte TCP_PSH = 0x08;
private enum ubyte TCP_ACK = 0x10;

private struct Fixture
{
@safe @nogc nothrow:
    int peerFd = -1; // socketpair end the scripted peer reads/writes
    int devFd = -1; // socketpair end wired into the mediator
    int traceFd = -1; // pipe write end; read end drains into traceBuf
    int traceReadFd = -1;
    ubyte[8192] traceBuf;
    size_t traceLen;
    Ipv4Stack stack;
    Ipv6Stack stack6;
    UdpEndpoint udp;
    TcpEndpoint tcp;
    SocketTable tbl;
    Services!TestLimits svc; // table on this struct is the test profile
    Mediator med;
    ulong clock = 10_000; // virtual clock, ms
    bool linked;

private:
    int[2] sv;
    ubyte[1518] rx;

public:
    @trusted void dispose()
    {
        if (peerFd >= 0)
            close(peerFd);
        if (devFd >= 0)
            close(devFd);
        if (traceFd >= 0)
            close(traceFd);
        if (traceReadFd >= 0)
            close(traceReadFd);
        peerFd = devFd = traceFd = traceReadFd = -1;
        linked = false;
    }

    /// socketpair loopback + real stack + services + mediator.
    @trusted bool bringUp(const(char)[] scenarioJson)
    {
        dispose();
        traceLen = 0;
        clock = 10_000;
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
            return false;
        peerFd = sv[0];
        devFd = sv[1];
        if (!setNonBlocking(peerFd) || !setNonBlocking(devFd))
            return false;
        int[2] fds;
        if (pipe(fds) != 0)
            return false;
        traceReadFd = fds[0];
        traceFd = fds[1];
        if (!setNonBlocking(traceReadFd))
            return false;
        Scenario sc;
        size_t line;
        if (!parseScenario(scenarioJson, sc, line))
            return false;
        Ipv4Config cfg;
        cfg.localIp = STACK_IP;
        cfg.netmask = [255, 255, 255, 0];
        cfg.gateway = [0, 0, 0, 0];
        cfg.localMac = STACK_MAC;
        if (!stack.init(cfg) || !tbl.link(&stack, &udp, &tcp))
            return false;
        linked = true;
        if (!svc.setup(&tbl))
            return false;
        return med.setup(devFd, sc, traceFd);
    }

    /// Dual-stack socketpair fixture: IPv4 + IPv6 stacks + services + mediator.
    @trusted bool bringUpDual(const(char)[] scenarioJson)
    {
        dispose();
        traceLen = 0;
        clock = 10_000;
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
            return false;
        peerFd = sv[0];
        devFd = sv[1];
        if (!setNonBlocking(peerFd) || !setNonBlocking(devFd))
            return false;
        int[2] fds;
        if (pipe(fds) != 0)
            return false;
        traceReadFd = fds[0];
        traceFd = fds[1];
        if (!setNonBlocking(traceReadFd))
            return false;
        Scenario sc;
        size_t line;
        if (!parseScenario(scenarioJson, sc, line))
            return false;
        Ipv4Config cfg;
        cfg.localIp = STACK_IP;
        cfg.netmask = [255, 255, 255, 0];
        cfg.gateway = [0, 0, 0, 0];
        cfg.localMac = STACK_MAC;
        Ipv6Config cfg6;
        cfg6.localIp = STACK_IP6;
        cfg6.prefixLen = 64;
        cfg6.gateway = PEER_IP6;
        cfg6.localMac = STACK_MAC;
        cfg6.skipDad = true;
        if (!stack.init(cfg) || !stack6.init(cfg6, clock)
                || !tbl.link(&stack, &udp, &tcp) || !tbl.linkV6(&stack6))
            return false;
        linked = true;
        if (!svc.setup(&tbl))
            return false;
        return med.setup(devFd, sc, traceFd);
    }

    /// Advances the virtual clock and pumps one full loop: released
    /// delays, inbound frames through the stack, socket timers, and
    /// the service listeners.
    @trusted void advance(ulong ms)
    {
        clock += ms;
        med.setClock(clock);
        med.flushDelays();
        drainInbound();
        size_t fired = 1;
        while (fired != 0)
            fired = pumpTimers();
        svc.step(clock, &sinkThunk, cast(void*)&this);
    }

    /// Peer write: hand one frame to the loopback device end.
    @trusted bool peerSend(const(ubyte)[] frame)
    {
        return write(peerFd, frame.ptr, frame.length) == cast(ptrdiff_t) frame.length;
    }

    /// Peer read: one frame, or false when nothing is pending.
    @trusted bool peerRecv(ubyte[] buf, out size_t n)
    {
        n = 0;
        while (true)
        {
            ptrdiff_t got = read(peerFd, buf.ptr, buf.length);
            if (got > 0)
            {
                n = cast(size_t) got;
                return true;
            }
            if (got == 0)
                return false;
            if (errno == EINTR)
                continue;
            return false; // EAGAIN or hard error
        }
    }

    /// True when the peer side has nothing queued.
    bool peerEmpty()
    {
        ubyte[1518] junk;
        size_t n;
        return !peerRecv(junk[], n);
    }

    /// True when the trace pipe contains needle. Drains the pipe
    /// into the fixture buffer first.
    @trusted bool traceHas(const(char)[] needle)
    {
        while (traceLen < traceBuf.length)
        {
            ptrdiff_t got = read(traceReadFd, traceBuf.ptr + traceLen, traceBuf.length - traceLen);
            if (got <= 0)
                break;
            traceLen += cast(size_t) got;
        }
        if (needle.length == 0 || traceLen < needle.length)
            return false;
        const(char)[] hay = cast(const(char)[]) traceBuf[0 .. traceLen];
        foreach (i; 0 .. traceLen - needle.length + 1)
            if (hay[i .. i + needle.length] == needle)
                return true;
        return false;
    }

private:
    size_t pumpTimers()
    {
        ubyte[1518] tx;
        size_t txLen;
        immutable size_t fired = tbl.tickTimers(clock, tx[], txLen);
        if (txLen > 0)
            med.sendOutbound(tx[0 .. txLen]);
        return fired;
    }

    void drainInbound()
    {
        ubyte[1518] tx;
        size_t n;
        while (med.nextInbound(rx[], n))
        {
            immutable size_t got = tbl.ingest(rx[0 .. n], clock, tx[]);
            if (got > 0)
                med.sendOutbound(tx[0 .. got]);
        }
    }

    /// The sink the services call for every emitted frame.
    static void sinkThunk(const(ubyte)[] frame, void* ctx) @trusted @nogc nothrow
    {
        (*cast(Fixture*) ctx).med.sendOutbound(frame);
    }
}

// -- scripted peer frame builders ----------------------------------------------

private void putU16(ubyte[] at, ushort v) pure @nogc nothrow
{
    at[0] = cast(ubyte)(v >> 8);
    at[1] = cast(ubyte)(v & 0xFF);
}

private void putU32(ubyte[] at, uint v) pure @nogc nothrow
{
    at[0] = cast(ubyte)(v >> 24);
    at[1] = cast(ubyte)((v >> 16) & 0xFF);
    at[2] = cast(ubyte)((v >> 8) & 0xFF);
    at[3] = cast(ubyte)(v & 0xFF);
}

/// Builds a 42-byte ARP request from the peer asking for targetIp.
private size_t buildArpRequest(ubyte[4] targetIp, ubyte[] buf) pure @nogc nothrow
{
    buf[0 .. 6] = BROADCAST;
    buf[6 .. 12] = PEER_MAC;
    putU16(buf[12 .. 14], 0x0806);
    putU16(buf[14 .. 16], 1); // hw type ethernet
    putU16(buf[16 .. 18], 0x0800); // proto ipv4
    buf[18] = 6; // hlen
    buf[19] = 4; // plen
    putU16(buf[20 .. 22], 1); // opcode request
    buf[22 .. 28] = PEER_MAC;
    buf[28 .. 32] = PEER_IP;
    buf[32 .. 38] = 0;
    buf[38 .. 42] = targetIp;
    return 42;
}

/// Builds a TCP/IPv4 frame from the peer to the stack echo port.
/// Checksums are correct: scenario rules, not fixture bugs, must
/// break frames.
private size_t buildTcp(uint seq, uint ack, ubyte flags, ushort window,
        const(ubyte)[] payload, ubyte[] buf) pure @nogc nothrow
{
    buf[0 .. 6] = STACK_MAC;
    buf[6 .. 12] = PEER_MAC;
    putU16(buf[12 .. 14], 0x0800);
    immutable size_t total = 40 + payload.length;
    buf[14] = 0x45;
    buf[15] = 0;
    putU16(buf[16 .. 18], cast(ushort) total);
    putU16(buf[18 .. 20], 7); // ip id
    putU16(buf[20 .. 22], 0x4000); // DF
    buf[22] = 64; // ttl
    buf[23] = 6; // proto tcp
    putU16(buf[24 .. 26], 0); // ip checksum, filled below
    buf[26 .. 30] = PEER_IP;
    buf[30 .. 34] = STACK_IP;
    putU16(buf[34 .. 36], PEER_PORT);
    putU16(buf[36 .. 38], TCP_ECHO_PORT);
    putU32(buf[38 .. 42], seq);
    putU32(buf[42 .. 46], ack);
    buf[46] = cast(ubyte)(5 << 4); // data offset 20
    buf[47] = flags;
    putU16(buf[48 .. 50], window);
    putU16(buf[50 .. 52], 0); // urgent pointer
    putU16(buf[52 .. 54], 0); // tcp checksum, filled below
    buf[54 .. 54 + payload.length] = payload;
    ubyte[] frame = buf[0 .. 54 + payload.length];
    putU16(frame[24 .. 26], internetChecksum(frame[14 .. 34]));
    putU16(frame[52 .. 54], tcpChecksum(PEER_IP, STACK_IP, frame[34 .. $]));
    return frame.length;
}

/// True when the frame is IPv4 Ethernet.
private bool isIpv4(const(ubyte)[] frame) pure @nogc nothrow
{
    return frame.length >= 54 && be16(frame[12 .. 14]) == 0x0800;
}

/// Pulls the TCP flags from a stack reply frame.
private ubyte tcpFlagsOf(const(ubyte)[] frame) pure @nogc nothrow
{
    if (!isIpv4(frame))
        return 0xFF;
    immutable size_t l4 = 14 + cast(size_t)(frame[14] & 0xF) * 4;
    return frame[l4 + 13];
}

/// Pulls the TCP sequence number from a stack reply frame.
private uint tcpSeqOf(const(ubyte)[] frame) pure @nogc nothrow
{
    if (!isIpv4(frame))
        return 0;
    immutable size_t l4 = 14 + cast(size_t)(frame[14] & 0xF) * 4;
    return (cast(uint) frame[l4 + 4] << 24) | (cast(uint) frame[l4 + 5] << 16) | (
            cast(uint) frame[l4 + 6] << 8) | frame[l4 + 7];
}

private uint tcpAckOf(const(ubyte)[] frame) pure @nogc nothrow
{
    if (!isIpv4(frame))
        return 0;
    immutable size_t l4 = 14 + cast(size_t)(frame[14] & 0xF) * 4;
    return (cast(uint) frame[l4 + 8] << 24) | (cast(uint) frame[l4 + 9] << 16) | (
            cast(uint) frame[l4 + 10] << 8) | frame[l4 + 11];
}

private const(ubyte)[] tcpPayloadOf(const(ubyte)[] frame) pure @nogc nothrow
{
    if (!isIpv4(frame))
        return null;
    immutable size_t l4 = 14 + cast(size_t)(frame[14] & 0xF) * 4;
    immutable size_t total = (cast(size_t) frame[16] << 8) | frame[17];
    immutable size_t end = 14 + total;
    immutable size_t dataOff = l4 + cast(size_t)(frame[l4 + 12] >> 4) * 4;
    if (end > frame.length || dataOff > end)
        return null;
    return frame[dataOff .. end];
}

/// Drives the peer side of a full handshake. Returns 1 on success.
/// Drives the peer side of a full handshake. peerAck receives the
/// acknowledgment number later segments must carry (the stack's
/// initial sequence number plus one). Returns 1 on success.
private int handshake(ref Fixture f, out uint peerAck)
{
    peerAck = 0;
    ubyte[1518] buf;
    immutable size_t n = buildTcp(1000, 0, TCP_SYN, 65535, null, buf[]);
    if (!f.peerSend(buf[0 .. n]))
        return -1;
    f.advance(2);
    size_t got;
    if (!f.peerRecv(buf[], got)
            || (tcpFlagsOf(buf[0 .. got]) & (TCP_SYN | TCP_ACK)) != (TCP_SYN | TCP_ACK))
        return 0;
    immutable uint ourSeq = tcpAckOf(buf[0 .. got]); // our next seq
    immutable uint ackWanted = tcpSeqOf(buf[0 .. got]) + 1; // their next seq
    immutable size_t m = buildTcp(ourSeq, ackWanted, TCP_ACK, 65535, null, buf[]);
    if (!f.peerSend(buf[0 .. m]))
        return -1;
    f.advance(2);
    peerAck = ackWanted;
    return 1;
}

// -- the tests -----------------------------------------------------------------

unittest
{
    // Clean path: the peer's ARP request is answered, the trace
    // records both directions.
    static Fixture f;
    assert(f.bringUp(`{ "rules": [] }`));
    ubyte[1518] buf;
    immutable size_t n = buildArpRequest(STACK_IP, buf[]);
    assert(f.peerSend(buf[0 .. n]));
    f.advance(3);
    size_t got;
    assert(f.peerRecv(buf[], got), "ARP reply must reach the peer");
    assert(be16(buf[12 .. 14]) == 0x0806, "reply is ARP");
    assert(be16(buf[20 .. 22]) == 2, "opcode reply");
    assert(buf[28 .. 32] == STACK_IP, "sender ip");
    assert(buf[22 .. 28] == STACK_MAC, "sender mac");
    assert(buf[0 .. 6] == PEER_MAC, "reply addressed to peer");
    assert(f.traceHas(`"dir":"i","act":"recv"`), "trace names the inbound frame");
    assert(f.traceHas(`"dir":"o","act":"pass"`), "trace names the outbound reply");
    f.dispose();
}

unittest
{
    // drop: an inbound SYN for the echo port never reaches the stack.
    static Fixture f;
    assert(f.bringUp(`{ "rules": [ { "dir": "in", "match": { "proto": "tcp",
        "dport": 7 }, "action": "drop" } ] }`));
    ubyte[1518] buf;
    immutable size_t n = buildTcp(1000, 0, TCP_SYN, 65535, null, buf[]);
    assert(f.peerSend(buf[0 .. n]));
    f.advance(5);
    assert(f.peerEmpty(), "dropped SYN must not answer");
    assert(f.traceHas(`"act":"drop"`), "trace records the drop");
    f.dispose();
}

unittest
{
    // corrupt: a bad TCP checksum hits the stack's silent discard.
    static Fixture f;
    assert(f.bringUp(`{ "rules": [ { "dir": "in", "match": { "proto": "tcp" },
        "action": "corrupt", "field": "tcp.checksum" } ] }`));
    ubyte[1518] buf;
    immutable size_t n = buildTcp(1000, 0, TCP_SYN, 65535, null, buf[]);
    assert(f.peerSend(buf[0 .. n]));
    f.advance(5);
    assert(f.peerEmpty(), "corrupted SYN must be discarded");
    assert(f.traceHas(`"act":"corrupt"`), "trace records the corruption");
    f.dispose();
}

unittest
{
    // delay: the reply waits for the virtual clock, then flows. The
    // due time counts from the emit, which happens inside the first
    // advance, so the release needs 40 ms past that point.
    static Fixture f;
    assert(f.bringUp(`{ "rules": [ { "dir": "out", "match": { "proto": "arp" },
        "action": "delay", "ms": 40 } ] }`));
    ubyte[1518] buf;
    immutable size_t n = buildArpRequest(STACK_IP, buf[]);
    assert(f.peerSend(buf[0 .. n]));
    f.advance(20);
    assert(f.peerEmpty(), "reply must still be held at +20ms");
    f.advance(30);
    assert(f.peerEmpty(), "reply must still be held at +50ms");
    f.advance(20);
    size_t got;
    assert(f.peerRecv(buf[], got), "reply flows after the clock passes the delay");
    assert(f.traceHas(`"act":"delay"`) && f.traceHas(`"act":"release"`),
            "trace records hold and release");
    f.dispose();
}

unittest
{
    // duplicate: the ARP reply arrives twice, byte-identical.
    static Fixture f;
    assert(f.bringUp(`{ "rules": [ { "dir": "out", "match": { "proto": "arp" },
        "action": "duplicate", "times": 2 } ] }`));
    ubyte[1518] buf, copy;
    immutable size_t n = buildArpRequest(STACK_IP, buf[]);
    assert(f.peerSend(buf[0 .. n]));
    f.advance(3);
    size_t got1, got2;
    assert(f.peerRecv(buf[], got1) && f.peerRecv(copy[], got2), "two copies expected");
    assert(got1 == got2 && buf[0 .. got1] == copy[0 .. got2], "copies identical");
    assert(f.traceHas(`"act":"dup"`), "trace records the duplicate");
    f.dispose();
}

unittest
{
    // mutate: ttl becomes the rule value and the IPv4 checksum stays
    // valid, so the mutation is the only visible change.
    static Fixture f;
    assert(f.bringUp(`{ "rules": [ { "dir": "out", "match": { "proto": "tcp" },
        "action": "mutate", "field": "ip.ttl", "value": 7 } ] }`));
    ubyte[1518] buf;
    immutable size_t n = buildTcp(1000, 0, TCP_SYN, 65535, null, buf[]);
    assert(f.peerSend(buf[0 .. n]));
    f.advance(3);
    size_t got;
    assert(f.peerRecv(buf[], got), "SYN-ACK flows under the mutation");
    assert(buf[14 + 8] == 7, "ttl mutated");
    ubyte[20] ipHdr;
    ipHdr[] = buf[14 .. 34];
    putU16(ipHdr[10 .. 12], 0);
    assert(be16(buf[24 .. 26]) == internetChecksum(ipHdr[]), "ip checksum repaired");
    f.dispose();
}

unittest
{
    // End-to-end through mediator + services: a full TCP echo
    // round-trip over the socketpair loopback.
    static Fixture f;
    assert(f.bringUp(`{ "rules": [] }`));
    uint peerAck;
    assert(handshake(f, peerAck) == 1, "handshake completes");
    ubyte[1518] buf;
    immutable size_t n = buildTcp(1001, peerAck, TCP_ACK | TCP_PSH, 65535,
            cast(const(ubyte)[]) "ping", buf[]);
    assert(f.peerSend(buf[0 .. n]));
    size_t got;
    bool echoed;
    foreach (round; 0 .. 10)
    {
        f.advance(3);
        while (f.peerRecv(buf[], got))
            if (tcpPayloadOf(buf[0 .. got]) == cast(const(ubyte)[]) "ping")
            {
                echoed = true;
                break;
            }
        if (echoed)
            break;
    }
    assert(echoed, "echo bytes must return through the mediator");
    assert(f.traceHas(`"act":"emit"`), "service frames are traced");
    f.dispose();
}

// -- IPv6 frame builders & dual-stack selftests -------------------------------

private size_t buildIcmpv6Echo(const(ubyte)[] payload, ubyte[] buf) pure @nogc nothrow
{
    buf[0 .. 6] = STACK_MAC;
    buf[6 .. 12] = PEER_MAC;
    putU16(buf[12 .. 14], 0x86DD);
    immutable size_t icmpLen = 8 + payload.length;
    buf[14] = 0x60;
    buf[15] = 0;
    buf[16] = 0;
    buf[17] = 0;
    putU16(buf[18 .. 20], cast(ushort) icmpLen);
    buf[20] = 58; // ICMPv6
    buf[21] = 64; // Hop Limit
    buf[22 .. 38] = PEER_IP6;
    buf[38 .. 54] = STACK_IP6;
    buf[54] = 128; // Echo Request
    buf[55] = 0;
    putU16(buf[56 .. 58], 0);
    putU16(buf[58 .. 60], 0x1234);
    putU16(buf[60 .. 62], 1);
    buf[62 .. 62 + payload.length] = payload;
    putU16(buf[56 .. 58], icmpv6Checksum(PEER_IP6, STACK_IP6, buf[54 .. 54 + icmpLen]));
    return 54 + icmpLen;
}

private size_t buildTcpV6(uint seq, uint ack, ubyte flags, ushort window,
        const(ubyte)[] payload, ubyte[] buf) pure @nogc nothrow
{
    buf[0 .. 6] = STACK_MAC;
    buf[6 .. 12] = PEER_MAC;
    putU16(buf[12 .. 14], 0x86DD);
    immutable size_t l4Len = 20 + payload.length;
    buf[14] = 0x60;
    buf[15] = 0;
    buf[16] = 0;
    buf[17] = 0;
    putU16(buf[18 .. 20], cast(ushort) l4Len);
    buf[20] = 6; // TCP
    buf[21] = 64; // Hop Limit
    buf[22 .. 38] = PEER_IP6;
    buf[38 .. 54] = STACK_IP6;
    putU16(buf[54 .. 56], PEER_PORT);
    putU16(buf[56 .. 58], TCP_ECHO_PORT);
    putU32(buf[58 .. 62], seq);
    putU32(buf[62 .. 66], ack);
    buf[66] = cast(ubyte)(5 << 4);
    buf[67] = flags;
    putU16(buf[68 .. 70], window);
    putU16(buf[70 .. 72], 0);
    putU16(buf[72 .. 74], 0);
    buf[74 .. 74 + payload.length] = payload;
    putU16(buf[72 .. 74], tcpv6Checksum(PEER_IP6, STACK_IP6, buf[54 .. 54 + l4Len]));
    return 54 + l4Len;
}

private size_t buildUdpV6(const(ubyte)[] payload, ubyte[] buf) pure @nogc nothrow
{
    buf[0 .. 6] = STACK_MAC;
    buf[6 .. 12] = PEER_MAC;
    putU16(buf[12 .. 14], 0x86DD);
    immutable size_t l4Len = 8 + payload.length;
    buf[14] = 0x60;
    buf[15] = 0;
    buf[16] = 0;
    buf[17] = 0;
    putU16(buf[18 .. 20], cast(ushort) l4Len);
    buf[20] = 17; // UDP
    buf[21] = 64;
    buf[22 .. 38] = PEER_IP6;
    buf[38 .. 54] = STACK_IP6;
    putU16(buf[54 .. 56], PEER_PORT);
    putU16(buf[56 .. 58], UDP_ECHO_PORT);
    putU16(buf[58 .. 60], cast(ushort) l4Len);
    putU16(buf[60 .. 62], 0);
    buf[62 .. 62 + payload.length] = payload;
    putU16(buf[60 .. 62], udpv6Checksum(PEER_IP6, STACK_IP6, buf[54 .. 54 + l4Len]));
    return 54 + l4Len;
}

/// Performs a real RFC 4861 NS->NA exchange so the stack learns PEER_MAC.
private void resolvePeerNdp(ref Fixture f)
{
    ubyte[128] ns;
    size_t nsLen = buildNdpNsFrame(PEER_MAC, PEER_IP6, STACK_IP6,
            false, true, PEER_MAC, ns[]);
    assert(nsLen > 0 && f.peerSend(ns[0 .. nsLen]));
    f.advance(2);
    size_t got;
    assert(f.peerRecv(ns[], got) && isIpv6(ns[0 .. got]) && ns[54] == 136,
            "stack must reply with NDP Neighbor Advertisement");
}

private bool isIpv6(const(ubyte)[] frame) pure @nogc nothrow
{
    return frame.length >= 54 && be16(frame[12 .. 14]) == 0x86DD;
}

@("dual-stack selftest: ICMPv6, TCPv6, UDPv6, ARP, and TCPv4 on one fixture")
unittest
{
    static Fixture f;
    assert(f.bringUpDual(`{ "rules": [] }`));
    ubyte[1518] buf;
    size_t got;

    // 1. ICMPv6 Echo Reply.
    immutable size_t en = buildIcmpv6Echo(cast(const(ubyte)[]) "v6", buf[]);
    assert(f.peerSend(buf[0 .. en]));
    f.advance(2);
    assert(f.peerRecv(buf[], got) && isIpv6(buf[0 .. got]) && buf[54] == 129);

    // 2. TCPv6 handshake + echo (after real RFC 4861 NS->NA resolution).
    resolvePeerNdp(f);
    immutable size_t sn = buildTcpV6(2000, 0, TCP_SYN, 65535, null, buf[]);
    assert(f.peerSend(buf[0 .. sn]));
    f.advance(2);
    assert(f.peerRecv(buf[], got) && isIpv6(buf[0 .. got])
            && (buf[67] & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK));
    immutable uint ack6 = (cast(uint) buf[58] << 24 | cast(uint) buf[59] << 16
            | cast(uint) buf[60] << 8 | buf[61]) + 1;
    immutable size_t an = buildTcpV6(2001, ack6, TCP_ACK | TCP_PSH, 65535,
            cast(const(ubyte)[]) "hi6", buf[]);
    assert(f.peerSend(buf[0 .. an]));
    bool tcp6Echoed;
    foreach (_; 0 .. 8)
    {
        f.advance(3);
        while (f.peerRecv(buf[], got))
        {
            if (isIpv6(buf[0 .. got]) && buf[20] == 6)
            {
                immutable size_t total = 54 + be16(buf[18 .. 20]);
                immutable size_t doff = 54 + cast(size_t)(buf[66] >> 4) * 4;
                if (total > doff && buf[doff .. total] == cast(const(ubyte)[]) "hi6")
                    tcp6Echoed = true;
            }
        }
        if (tcp6Echoed)
            break;
    }
    assert(tcp6Echoed, "TCPv6 echo must return");

    // 3. UDPv6 echo.
    immutable size_t un = buildUdpV6(cast(const(ubyte)[]) "u6", buf[]);
    assert(f.peerSend(buf[0 .. un]));
    bool udp6Echoed;
    foreach (_; 0 .. 5)
    {
        f.advance(3);
        while (f.peerRecv(buf[], got))
            if (isIpv6(buf[0 .. got]) && buf[20] == 17
                    && got >= 64 && buf[62 .. 64] == cast(const(ubyte)[]) "u6")
                udp6Echoed = true;
        if (udp6Echoed)
            break;
    }
    assert(udp6Echoed, "UDPv6 echo must return");

    // 4. IPv4 ARP + TCPv4 echo on the same dual-stack fixture.
    immutable size_t arpN = buildArpRequest(STACK_IP, buf[]);
    assert(f.peerSend(buf[0 .. arpN]));
    f.advance(2);
    assert(f.peerRecv(buf[], got) && be16(buf[12 .. 14]) == 0x0806);
    uint peerAck;
    assert(handshake(f, peerAck) == 1, "IPv4 handshake on dual-stack fixture");
    f.dispose();
}

@("mediator IPv6 drop, mutate with checksum repair, and corrupt discard")
unittest
{
    // Drop by IPv6 src + icmpv6.
    static Fixture fDrop;
    assert(fDrop.bringUpDual(`{ "rules": [
        { "dir": "in", "match": { "src": "fd00::1", "proto": "icmpv6" }, "action": "drop" },
        { "dir": "in", "match": { "proto": "ipv6", "dport": 7 }, "action": "drop" }
    ] }`));
    ubyte[1518] buf;
    immutable size_t en = buildIcmpv6Echo(cast(const(ubyte)[]) "v6", buf[]);
    assert(fDrop.peerSend(buf[0 .. en]));
    fDrop.advance(3);
    assert(fDrop.peerEmpty(), "dropped ICMPv6 echo must not answer");
    immutable size_t sn = buildTcpV6(2000, 0, TCP_SYN, 65535, null, buf[]);
    assert(fDrop.peerSend(buf[0 .. sn]));
    fDrop.advance(3);
    assert(fDrop.peerEmpty(), "dropped TCPv6 SYN must not answer");
    fDrop.dispose();

    // Mutate ipv6.hlim, ipv6.tc, ipv6.nh, ipv6.ext_nh, icmpv6.type, tcp.window (with csum repair).
    Frame fr;
    Meta m;
    fr.len = buildIcmpv6Echo(cast(const(ubyte)[]) "ab", fr.data[]);
    assert(frameMeta(fr.bytes(), m) && m.ipv6 && m.icmpv6);
    assert(Mediator.editField(fr, m, RuleField.ipv6HopLimit, 254));
    assert(fr.data[21] == 254);
    assert(Mediator.editField(fr, m, RuleField.ipv6TrafficClass, 0xAB));
    assert((fr.data[14] & 0xF0) == 0x60 && (fr.data[14] & 0x0F) == 0x0A
            && (fr.data[15] & 0xF0) == 0xB0);
    assert(Mediator.editField(fr, m, RuleField.icmpv6Type, 128));
    Mediator.refixChecksums(fr, m, RuleField.icmpv6Type);
    assert(icmpv6Checksum(m.src6, m.dst6, fr.data[m.l4Off .. m.l4Off + m.l4Len]) == 0);
    assert(Mediator.corruptChecksum(fr, m, RuleField.icmpv6Checksum));
    assert(icmpv6Checksum(m.src6, m.dst6, fr.data[m.l4Off .. m.l4Off + m.l4Len]) != 0);

    // Mutate ext_nh on a DestOpts-wrapped IPv6 TCP frame.
    Frame fe;
    fe.len = 54 + 8 + 20;
    fe.data[0 .. fe.len] = 0;
    fe.data[12] = 0x86;
    fe.data[13] = 0xDD;
    fe.data[14] = 0x60;
    putU16(fe.data[18 .. 20], 28);
    fe.data[20] = 60; // DestOpts
    fe.data[21] = 64;
    fe.data[22 .. 38] = PEER_IP6;
    fe.data[38 .. 54] = STACK_IP6;
    fe.data[54] = 6; // TCP next header inside DestOpts
    fe.data[55] = 0; // 8-byte extension header
    fe.data[56] = 1; // PadN
    fe.data[57] = 4;
    putU16(fe.data[62 .. 64], PEER_PORT);
    putU16(fe.data[64 .. 66], TCP_ECHO_PORT);
    assert(frameMeta(fe.bytes(), m) && m.ipv6 && m.extHdrLen == 8 && m.proto == 6 && m.l4);
    assert(Mediator.editField(fe, m, RuleField.ipv6ExtNextHeader, 17));
    assert(fe.data[54] == 17);
    assert(Mediator.editField(fe, m, RuleField.tcpWindow, 4096));
    Mediator.refixChecksums(fe, m, RuleField.tcpWindow);
    assert(tcpv6Checksum(m.src6, m.dst6, fe.data[m.l4Off .. m.l4Off + m.l4Len]) == 0);
    assert(Mediator.corruptChecksum(fe, m, RuleField.tcpChecksum));
    assert(tcpv6Checksum(m.src6, m.dst6, fe.data[m.l4Off .. m.l4Off + m.l4Len]) != 0);

    // Corrupt ICMPv6/TCPv6/UDPv6 checksums on live dual-stack fixture -> silent discard.
    static Fixture fCor;
    assert(fCor.bringUpDual(`{ "rules": [
        { "dir": "in", "match": { "proto": "icmpv6" }, "action": "corrupt", "field": "icmpv6.checksum" },
        { "dir": "in", "match": { "proto": "tcp" }, "action": "corrupt", "field": "tcp.checksum" },
        { "dir": "in", "match": { "proto": "udp" }, "action": "corrupt", "field": "udp.checksum" }
    ] }`));
    assert(fCor.peerSend(buf[0 .. buildIcmpv6Echo(cast(const(ubyte)[]) "x", buf[])]));
    assert(fCor.peerSend(buf[0 .. buildTcpV6(2000, 0, TCP_SYN, 65535, null, buf[])]));
    assert(fCor.peerSend(buf[0 .. buildUdpV6(cast(const(ubyte)[]) "x", buf[])]));
    fCor.advance(5);
    assert(fCor.peerEmpty(), "corrupted IPv6 frames must be discarded");
    assert(fCor.traceHas(`"act":"corrupt"`));
    fCor.dispose();
}

@("apps regression: connReset frees echo slots and udpPending times out")
unittest
{
    static size_t buildTcpPort(ushort sport, uint seq, uint ack, ubyte flags,
            ushort window, ubyte[] buf) pure @nogc nothrow
    {
        size_t n = buildTcp(seq, ack, flags, window, null, buf);
        putU16(buf[34 .. 36], sport);
        putU16(buf[52 .. 54], 0);
        putU16(buf[52 .. 54], tcpChecksum(PEER_IP, STACK_IP, buf[34 .. n]));
        return n;
    }

    // 1. Eight sequential RST-closed connections exceed TestLimits's 6 child slots.
    static Fixture fRst;
    assert(fRst.bringUp(`{ "rules": [] }`));
    ubyte[1518] buf;
    size_t got;
    assert(fRst.peerSend(buf[0 .. buildArpRequest(STACK_IP, buf[])]));
    fRst.advance(2);
    while (fRst.peerRecv(buf[], got)) {}
    foreach (k; 0 .. 8)
    {
        immutable ushort sport = cast(ushort)(PEER_PORT + k);
        immutable uint base = 3000 + cast(uint)(k * 100);
        assert(fRst.peerSend(buf[0 .. buildTcpPort(sport, base, 0, TCP_SYN, 8192, buf[])]));
        fRst.advance(2);
        bool sawSynAck;
        uint iss;
        while (fRst.peerRecv(buf[], got))
        {
            if (isIpv4(buf[0 .. got]) && tcpFlagsOf(buf[0 .. got]) == (TCP_SYN | TCP_ACK))
            {
                sawSynAck = true;
                iss = tcpSeqOf(buf[0 .. got]);
            }
        }
        assert(sawSynAck, "RST-closed echo slot was not recycled");
        assert(fRst.peerSend(buf[0 .. buildTcpPort(sport, base + 1, iss + 1, TCP_ACK, 8192, buf[])]));
        fRst.advance(2);
        assert(fRst.peerSend(buf[0 .. buildTcpPort(sport, base + 1, iss + 1, TCP_RST | TCP_ACK, 8192, buf[])]));
        fRst.advance(3);
        while (fRst.peerRecv(buf[], got)) {}
    }
    fRst.dispose();

    // 2. Unresolved UDPv6 reply times out instead of flooding multicast NS forever.
    static Fixture fUdp;
    assert(fUdp.bringUpDual(`{ "rules": [] }`));
    assert(fUdp.peerSend(buf[0 .. buildUdpV6(cast(const(ubyte)[]) "u6", buf[])]));
    // Advance past UDP_PENDING_TIMEOUT_MS (3500 ms) plus the last NDP entry's 3 probes.
    foreach (_; 0 .. 16)
    {
        fUdp.advance(500);
        while (fUdp.peerRecv(buf[], got)) {}
    }
    // Verify multicast NS stopped.
    bool sawLateNs;
    foreach (_; 0 .. 4)
    {
        fUdp.advance(500);
        while (fUdp.peerRecv(buf[], got))
            if (isIpv6(buf[0 .. got]) && buf[20] == 58 && buf[54] == 135)
                sawLateNs = true;
    }
    assert(!sawLateNs, "multicast NS continued after udpPending timeout");
    // After NDP resolves, a new UDPv6 echo succeeds.
    resolvePeerNdp(fUdp);
    assert(fUdp.peerSend(buf[0 .. buildUdpV6(cast(const(ubyte)[]) "ok", buf[])]));
    bool udp6Echoed;
    foreach (_; 0 .. 5)
    {
        fUdp.advance(3);
        while (fUdp.peerRecv(buf[], got))
            if (isIpv6(buf[0 .. got]) && buf[20] == 17
                    && got >= 64 && buf[62 .. 64] == cast(const(ubyte)[]) "ok")
                udp6Echoed = true;
        if (udp6Echoed)
            break;
    }
    assert(udp6Echoed, "UDPv6 echo must recover after udpPending timeout");
    fUdp.dispose();
}
