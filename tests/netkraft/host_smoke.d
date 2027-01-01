/// Host platform smoke tests (ticket 890759119f). A loopback device
/// plus HostRuntime plus SocketTable, driven by a virtual clock that
/// advances one millisecond per pump round. No /dev/net/tun, no root,
/// no podman: these run inside make test on any machine.
module netkraft.host_smoke;

import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.plat.host.device;
import netkraft.plat.host.runtime;
import netkraft.plat.host.tuntap : writeFrame;
import netkraft.posix.socket;

@safe @nogc nothrow:

private immutable ubyte[4] SMOKE_IP = [10, 88, 0, 2];
private immutable ubyte[4] ANY_IP = [0, 0, 0, 0];
private immutable ubyte[6] SMOKE_MAC = [0x02, 0, 0, 0, 0, 2];

/// Brings up a loopback runtime with the smoke address.
private bool setUp(ref HostRuntime rt)
{
    NetDevice dev;
    if (!dev.openLoopback())
        return false;
    Ipv4Config cfg;
    cfg.localIp = SMOKE_IP;
    cfg.netmask = [255, 255, 255, 0];
    cfg.gateway = [0, 0, 0, 0];
    cfg.localMac = SMOKE_MAC;
    return rt.init(cfg, dev);
}

/// One virtual millisecond: pump device and timers once.
private void tick(ref HostRuntime rt, ref ulong nowMs)
{
    nowMs += 1;
    rt.step(nowMs, &deviceSink, &rt.dev);
}

/// True when the frame carries IPv4; an ARP request means the stack
/// swallowed the round while the peer was still resolving.
private bool isIpv4Frame(const(ubyte)[] f) pure @nogc nothrow
{
    return f.length > 13 && f[12] == 0x08 && f[13] == 0x00;
}

/// Drains data through send() exactly like the echo service, sinking
/// every emitted frame to the loopback device.
private void emitBytes(ref HostRuntime rt, int fd, const(ubyte)[] data, ulong nowMs)
{
    size_t off;
    while (off < data.length)
    {
        size_t written, txLen;
        const SocketError e = rt.tbl.send(fd, data[off .. $], nowMs, rt.tx[], written, txLen);
        if (txLen > 0)
            assert(writeFrame(rt.dev.txFd, rt.tx[0 .. txLen]));
        if (e != SocketError.ok || written == 0)
            break;
        off += written;
    }
    assert(off == data.length);
}

@("loopback TCP echo: self-connect handshakes, echoes, and closes")
unittest
{
    static HostRuntime rt; // serve-profile table is tens of MB: not stack
    assert(setUp(rt));
    ulong now = 1_000;

    int listenFd = rt.tbl.socket(SocketType.stream);
    assert(listenFd >= 0);
    assert(rt.tbl.bind(listenFd, ANY_IP, 7) == SocketError.ok);
    assert(rt.tbl.listen(listenFd, 4) == SocketError.ok);

    int connFd = rt.tbl.socket(SocketType.stream);
    assert(connFd >= 0);
    size_t txLen;
    const SocketError ce = rt.tbl.connect(connFd, SMOKE_IP, 7, now, rt.tx[], txLen);
    assert(ce == SocketError.ok || ce == SocketError.wouldBlock);
    bool synPending = txLen == 0 || !isIpv4Frame(rt.tx[0 .. txLen]);
    if (txLen > 0)
        assert(writeFrame(rt.dev.txFd, rt.tx[0 .. txLen]));

    int child = -1;
    ubyte[4] peerIp;
    ushort peerPort;
    bool sent = false, echoed = false, accepted = false;
    enum string PAYLOAD = "nk-smoke";
    ubyte[64] got, scratch;
    size_t gotLen;

    foreach (round; 0 .. 400)
    {
        tick(rt, now);
        if (rt.tbl.hasUdpPendingReady())
        {
            size_t ptx;
            if (rt.tbl.flushOneUdpPending(now, rt.tx[], ptx) && ptx > 0)
                assert(writeFrame(rt.dev.txFd, rt.tx[0 .. ptx]));
        }

        // Active side: keep asking for the SYN until it reaches the
        // wire, exactly as the harness control connector does.
        if (synPending)
        {
            size_t n;
            const SocketError e = rt.tbl.connectPoll(connFd, now, rt.tx[], n);
            if (n > 0)
            {
                assert(writeFrame(rt.dev.txFd, rt.tx[0 .. n]));
                if (isIpv4Frame(rt.tx[0 .. n]))
                    synPending = false;
            }
            assert(e == SocketError.ok || e == SocketError.wouldBlock, "connectPoll failed");
        }

        // Passive side: accept, then echo everything back.
        if (!accepted && rt.tbl.accept(listenFd, child, peerIp, peerPort) == SocketError.ok)
            accepted = true;
        if (child >= 0)
        {
            size_t m;
            if (rt.tbl.recv(child, scratch[], m) == SocketError.ok && m > 0)
                emitBytes(rt, child, scratch[0 .. m], now);
        }

        // Connector: send once established, then collect the echo.
        TcpState st;
        if (!sent && rt.tbl.stateOf(connFd, st) && st == TcpState.ESTABLISHED)
        {
            sent = true;
            emitBytes(rt, connFd, cast(const(ubyte)[]) PAYLOAD, now);
        }
        if (sent && !echoed)
        {
            size_t m;
            while (rt.tbl.recv(connFd, scratch[], m) == SocketError.ok && m > 0)
            {
                const size_t room = got.length - gotLen;
                const size_t take = m < room ? m : room;
                got[gotLen .. gotLen + take] = scratch[0 .. take];
                gotLen += take;
                if (gotLen >= PAYLOAD.length)
                {
                    echoed = true;
                    break;
                }
            }
        }
        if (echoed)
            break;
    }

    assert(accepted);
    assert(sent);
    assert(echoed);
    assert(got[0 .. PAYLOAD.length] == cast(const(ubyte)[]) PAYLOAD);
    assert(peerIp == SMOKE_IP);

    // Orderly close: the connector slot frees on close(); the FIN
    // drains into the loopback without a hard error.
    size_t finLen;
    rt.tbl.close(connFd, now, rt.tx[], finLen);
    if (finLen > 0)
        assert(writeFrame(rt.dev.txFd, rt.tx[0 .. finLen]));
    assert(!rt.tbl.isOpen(connFd));
    foreach (round; 0 .. 50)
        tick(rt, now);
    rt.close();
}

@("loopback UDP echo: self sendTo returns on the same bind")
unittest
{
    static HostRuntime rt; // serve-profile table is tens of MB: not stack
    assert(setUp(rt));
    ulong now = 5_000;

    int fd = rt.tbl.socket(SocketType.dgram);
    assert(fd >= 0);
    assert(rt.tbl.bind(fd, ANY_IP, 7) == SocketError.ok);

    enum string MSG = "pong!";
    bool sent = false, recvd = false;
    ubyte[64] got;
    size_t n;
    ubyte[4] src;
    ushort srcPort;

    foreach (round; 0 .. 400)
    {
        tick(rt, now);
        if (rt.tbl.hasUdpPendingReady())
        {
            size_t ptx;
            if (rt.tbl.flushOneUdpPending(now, rt.tx[], ptx) && ptx > 0)
                assert(writeFrame(rt.dev.txFd, rt.tx[0 .. ptx]));
        }

        // Retry until the datagram itself (not an ARP round) leaves;
        // wouldBlock keeps the reply queued, like the UDP echo service.
        if (!sent)
        {
            size_t written, txLen;
            const SocketError e = rt.tbl.sendTo(fd, SMOKE_IP, 7,
                    cast(const(ubyte)[]) MSG, now, rt.tx[], written, txLen);
            if (txLen > 0)
                assert(writeFrame(rt.dev.txFd, rt.tx[0 .. txLen]));
            if (e == SocketError.ok && written == MSG.length)
                sent = true;
        }
        if (sent && rt.tbl.recvFrom(fd, got[], n, src, srcPort) == SocketError.ok && n > 0)
        {
            recvd = true;
            break;
        }
    }

    assert(sent);
    assert(recvd);
    assert(n == MSG.length && got[0 .. n] == cast(const(ubyte)[]) MSG);
    assert(src == SMOKE_IP && srcPort == 7);
    rt.close();
}

@("device pump round on a quiet loopback emits nothing")
unittest
{
    static HostRuntime rt; // serve-profile table is tens of MB: not stack
    assert(setUp(rt));
    // One round with no inbound frame and no due timer sinks zero frames.
    assert(rt.step(10_000, &deviceSink, &rt.dev) == 0);
    rt.close();
}
