/// Host platform application suite (ticket 890759119f), moved from the
/// Phase 7 harness (ticket 729b145583). One step() call advances TCP
/// echo (port 7), UDP echo (port 7), a minimal HTTP responder (port
/// 80), and the active-open control port (ticket 1b2416a05d). Every
/// call is nonblocking, matching the shim: the host runner and the
/// sample app drive step() from their loop with their own clock.
///
/// The HTTP responder answers one request per connection with a
/// fixed 200 response, then closes. That is enough for the tcpreq
/// ALP probes: a status line, headers, a body, and a clean FIN.
///
/// The control port lets a wire script drive a NetKraft active open:
/// one UDP datagram per command, no reply.
///
///   connect <ip> <port> [payload]  open TCP to ip:port; send the
///                                  payload bytes once established
///   close                          close the newest open connector
module netkraft.plat.host.apps;

import netkraft.meta.config : AppLimits, SocketLimits;
import netkraft.plat.host.runtime : FrameSink;
import netkraft.posix.socket;

@safe @nogc nothrow:

/// Fixed listener ports shipped with the host platform.
enum ushort TCP_ECHO_PORT = 7;
enum ushort UDP_ECHO_PORT = 7;
enum ushort HTTP_PORT = 80;

/// Active-open control listener (ticket 1b2416a05d, packetdrill suite).
enum ushort CONTROL_PORT = 9;

/// Frames a service call emits go to the sink (a device or mediator).
/// The sink alias comes from netkraft.plat.host.runtime.

/// HTTP/1.0 fixed response. Connection: close matches the close()
/// the service issues right after the reply drains.
enum string HTTP_REPLY = "HTTP/1.0 200 OK\r\n" ~ "Content-Type: text/plain\r\n"
    ~ "Content-Length: 9\r\n" ~ "Connection: close\r\n" ~ "\r\n" ~ "netkraft\n";

private enum MAX_ECHO = 6; // accepted echo children
private enum MAX_HTTP = 3; // accepted HTTP children
private enum MAX_CONNECT = 4; // active-open connector slots
private enum RX_CAP = 2048; // per-connection HTTP gather room
private enum ulong UDP_PENDING_TIMEOUT_MS = 3_500; // bound ARP/NDP retry loop

/// One connector slot: a TCP descriptor the control port opened. The
/// payload rides out once the handshake completes. needsSyn records a
/// SYN the stack swallowed while ARP was still resolving: the service
/// repeats it with connectPoll until the SYN itself reaches the wire.
private struct ConnSlot
{
@safe @nogc nothrow:
    int fd = -1;
    ubyte[256] data;
    size_t dataLen;
    bool flushed;
    bool needsSyn;
}

private struct HttpConn
{
@safe @nogc nothrow:
    int fd = -1;
    ubyte[RX_CAP] rx;
    size_t rxLen;
    bool headerDone;
}

/// The plat/host service suite over a socket table of any limits
/// profile. The default is AppLimits, the runtime profile; conformance
/// runners keep the small stack-allocated test profile. [Ticket
/// 4cc35e1a32]
struct Services(SocketLimits L = AppLimits)
{
@safe @nogc nothrow:
    SocketTableT!L* tbl;
    int tcpListenFd = -1;
    int udpFd = -1;
    int httpListenFd = -1;
    int ctrlFd = -1;
    int[MAX_ECHO] echoFds = -1;
    HttpConn[MAX_HTTP] httpConns;
    ConnSlot[MAX_CONNECT] conns;
    bool dualStack;

private:
    ubyte[1518] tx;
    ubyte[2048] scratch;
    // One pending UDP reply while ARP/NDP resolves the peer.
    ubyte[4] udpPeerIp;
    ubyte[16] udpPeerIp6;
    ushort udpPeerPort;
    ubyte[512] udpPeerData;
    size_t udpPeerLen;
    bool udpPending;
    ulong udpPendingSinceMs;

public:
    /// Creates and binds the service listeners. Uses dual-stack AF_INET6
    /// sockets when the table has an IPv6 stack linked. Call after link().
    bool setup(SocketTableT!L* t)
    {
        static immutable ubyte[4] anyIp = [0, 0, 0, 0];
        static immutable ubyte[16] anyIp6 = (ubyte[16]).init;
        tbl = t;
        dualStack = tbl.hasIpv6();
        if (dualStack)
        {
            udpFd = tbl.socketV6(SocketType.dgram);
            if (udpFd < 0 || tbl.bindV6(udpFd, anyIp6, UDP_ECHO_PORT) != SocketError.ok)
                return false;
            tcpListenFd = tbl.socketV6(SocketType.stream);
            if (tcpListenFd < 0 || tbl.bindV6(tcpListenFd, anyIp6, TCP_ECHO_PORT) != SocketError.ok)
                return false;
            if (tbl.listen(tcpListenFd, 4) != SocketError.ok)
                return false;
            httpListenFd = tbl.socketV6(SocketType.stream);
            if (httpListenFd < 0 || tbl.bindV6(httpListenFd, anyIp6, HTTP_PORT) != SocketError.ok)
                return false;
            if (tbl.listen(httpListenFd, 4) != SocketError.ok)
                return false;
            ctrlFd = tbl.socketV6(SocketType.dgram);
            if (ctrlFd < 0 || tbl.bindV6(ctrlFd, anyIp6, CONTROL_PORT) != SocketError.ok)
                return false;
            return true;
        }
        udpFd = tbl.socket(SocketType.dgram);
        if (udpFd < 0 || tbl.bind(udpFd, anyIp, UDP_ECHO_PORT) != SocketError.ok)
            return false;
        tcpListenFd = tbl.socket(SocketType.stream);
        if (tcpListenFd < 0 || tbl.bind(tcpListenFd, anyIp, TCP_ECHO_PORT) != SocketError.ok)
            return false;
        if (tbl.listen(tcpListenFd, 4) != SocketError.ok)
            return false;
        httpListenFd = tbl.socket(SocketType.stream);
        if (httpListenFd < 0 || tbl.bind(httpListenFd, anyIp, HTTP_PORT) != SocketError.ok)
            return false;
        if (tbl.listen(httpListenFd, 4) != SocketError.ok)
            return false;
        ctrlFd = tbl.socket(SocketType.dgram);
        if (ctrlFd < 0 || tbl.bind(ctrlFd, anyIp, CONTROL_PORT) != SocketError.ok)
            return false;
        return true;
    }

    /// Advances every service by one poll round at virtual time nowMs.
    void step(ulong nowMs, FrameSink sink, void* ctx)
    {
        stepUdp(nowMs, sink, ctx);
        stepControl(nowMs, sink, ctx);
        stepAccepts(nowMs, sink, ctx);
        stepEcho(nowMs, sink, ctx);
        stepHttp(nowMs, sink, ctx);
    }

private:
    /// Runs one control round: apply a queued command, then flush the
    /// payload of every connector whose handshake has completed. A
    /// connector that failed or vanished frees its slot. The runner
    /// timer already retransmits an outstanding SYN.
    void stepControl(ulong nowMs, FrameSink sink, void* ctx)
    {
        size_t n;
        ushort srcPort;
        SocketError cmdErr;
        if (dualStack)
        {
            ubyte[16] src6;
            cmdErr = tbl.recvFromV6(ctrlFd, scratch[], n, src6, srcPort);
        }
        else
        {
            ubyte[4] src;
            cmdErr = tbl.recvFrom(ctrlFd, scratch[], n, src, srcPort);
        }
        if (cmdErr == SocketError.ok && n > 0)
            runCommand(scratch[0 .. n], nowMs, sink, ctx);
        foreach (k; 0 .. MAX_CONNECT)
        {
            if (conns[k].fd < 0)
                continue;
            TcpState st;
            if (!tbl.stateOf(conns[k].fd, st))
            {
                conns[k] = ConnSlot.init;
                continue;
            }
            if (conns[k].needsSyn && st == TcpState.SYN_SENT)
            {
                // The first SYN met an unresolved ARP entry. Keep
                // asking connectPoll until the SYN frame itself (not
                // an ARP request) reaches the sink. The runner timers
                // own every later SYN retransmit.
                size_t txLen;
                const SocketError ce = tbl.connectPoll(conns[k].fd, nowMs, tx[], txLen);
                if (txLen > 0)
                {
                    sink(tx[0 .. txLen], ctx);
                    if (tx[12] == 0x08 && tx[13] == 0x00)
                        conns[k].needsSyn = false; // IPv4 ethertype: the SYN is out
                }
                if (ce != SocketError.ok && ce != SocketError.wouldBlock)
                    conns[k] = ConnSlot.init;
                continue;
            }
            if (st == TcpState.ESTABLISHED && !conns[k].flushed)
            {
                conns[k].flushed = true;
                if (conns[k].dataLen > 0)
                    echoBytes(conns[k].fd, conns[k].data[0 .. conns[k].dataLen], nowMs, sink, ctx);
            }
            else if (st != TcpState.SYN_SENT && st != TcpState.SYN_RECEIVED
                    && st != TcpState.ESTABLISHED)
                conns[k] = ConnSlot.init; // closed, reset, or closing
        }
    }

    /// Applies one control datagram. Unknown commands are ignored.
    void runCommand(const(ubyte)[] cmd, ulong nowMs, FrameSink sink, void* ctx)
    {
        ubyte[4] ip;
        ushort port;
        size_t dataOff;
        static immutable char[] tfoHead = "tfo_connect ";
        if (cmd.length > tfoHead.length
                && cast(const(char)[]) cmd[0 .. tfoHead.length] == tfoHead
                && parseIpPortTail(cmd[tfoHead.length .. $], ip, port, dataOff))
        {
            dataOff += tfoHead.length;
            int slot = freeConnSlot();
            if (slot < 0)
                return;
            int fd = tbl.socket(SocketType.stream);
            if (fd < 0)
                return;
            size_t i = dataOff;
            if (i < cmd.length && cmd[i] == ' ')
                i += 1;
            size_t j = cmd.length;
            while (j > i && (cmd[j - 1] == '\n' || cmd[j - 1] == '\r'))
                j -= 1;
            const(ubyte)[] earlyPayload = j > i ? cmd[i .. j] : null;
            size_t written = 0;
            size_t txLen = 0;
            const SocketError e = tbl.connectFastOpen(fd, ip, port, earlyPayload, nowMs,
                    tx[], written, txLen);
            if (txLen > 0)
                sink(tx[0 .. txLen], ctx);
            if (e != SocketError.ok && e != SocketError.wouldBlock)
            {
                closeFd(fd, nowMs, sink, ctx);
                return;
            }
            conns[slot].fd = fd;
            conns[slot].needsSyn = txLen == 0 || !isIpv4Frame(tx[0 .. txLen]);
            // Bytes already accepted into txRing by connectFastOpen must not be resent.
            if (written < earlyPayload.length)
            {
                const(ubyte)[] rem = earlyPayload[written .. $];
                conns[slot].dataLen = rem.length < conns[slot].data.length
                    ? rem.length : conns[slot].data.length;
                conns[slot].data[0 .. conns[slot].dataLen] = rem[0 .. conns[slot].dataLen];
            }
            else
            {
                conns[slot].dataLen = 0;
            }
            return;
        }
        if (parseConnectCmd(cmd, ip, port, dataOff))
        {
            int slot = freeConnSlot();
            if (slot < 0)
                return;
            int fd = tbl.socket(SocketType.stream);
            if (fd < 0)
                return;
            size_t txLen;
            const SocketError e = tbl.connect(fd, ip, port, nowMs, tx[], txLen);
            if (txLen > 0)
                sink(tx[0 .. txLen], ctx);
            if (e != SocketError.ok && e != SocketError.wouldBlock)
            {
                closeFd(fd, nowMs, sink, ctx);
                return;
            }
            conns[slot].fd = fd;
            conns[slot].needsSyn = txLen == 0 || !isIpv4Frame(tx[0 .. txLen]);
            size_t i = dataOff;
            if (i < cmd.length && cmd[i] == ' ')
                i += 1; // the single space before the payload
            size_t j = cmd.length;
            while (j > i && (cmd[j - 1] == '\n' || cmd[j - 1] == '\r'))
                j -= 1;
            immutable size_t len = j - i;
            conns[slot].dataLen = len < conns[slot].data.length ? len : conns[slot].data.length;
            conns[slot].data[0 .. conns[slot].dataLen] = cmd[i .. i + conns[slot].dataLen];
            return;
        }
        static immutable char[] closeWord = "close";
        if (cmd.length >= closeWord.length
                && cast(const(char)[]) cmd[0 .. closeWord.length] == closeWord)
        {
            foreach_reverse (k; 0 .. MAX_CONNECT)
                if (conns[k].fd >= 0)
                {
                    closeFd(conns[k].fd, nowMs, sink, ctx);
                    conns[k] = ConnSlot.init;
                    return;
                }
        }
    }

    int freeConnSlot() pure nothrow
    {
        foreach (k; 0 .. MAX_CONNECT)
            if (conns[k].fd < 0)
                return cast(int) k;
        return -1;
    }

    void stepUdp(ulong nowMs, FrameSink sink, void* ctx)
    {
        if (!udpPending)
        {
            size_t n;
            ushort port;
            SocketError re;
            if (dualStack)
            {
                ubyte[16] src6;
                re = tbl.recvFromV6(udpFd, scratch[], n, src6, port);
                if (re != SocketError.ok || n == 0)
                    return;
                udpPeerIp6 = src6;
            }
            else
            {
                ubyte[4] src;
                re = tbl.recvFrom(udpFd, scratch[], n, src, port);
                if (re != SocketError.ok || n == 0)
                    return;
                udpPeerIp = src;
            }
            udpPeerPort = port;
            udpPeerLen = n < udpPeerData.length ? n : udpPeerData.length;
            udpPeerData[0 .. udpPeerLen] = scratch[0 .. udpPeerLen];
            udpPending = true;
            udpPendingSinceMs = nowMs;
        }
        size_t txLen;
        SocketError se;
        if (dualStack)
        {
            se = tbl.sendToV6(udpFd, udpPeerIp6, udpPeerPort,
                    udpPeerData[0 .. udpPeerLen], nowMs, tx[], txLen);
        }
        else
        {
            size_t written;
            se = tbl.sendTo(udpFd, udpPeerIp, udpPeerPort,
                    udpPeerData[0 .. udpPeerLen], nowMs, tx[], written, txLen);
        }
        if (txLen > 0)
            sink(tx[0 .. txLen], ctx);
        if (se == SocketError.ok || se != SocketError.wouldBlock
                || (nowMs >= udpPendingSinceMs
                    && nowMs - udpPendingSinceMs >= UDP_PENDING_TIMEOUT_MS))
            udpPending = false; // drop permanent errors or expired retries
    }

    void stepAccepts(ulong nowMs, FrameSink sink, void* ctx)
    {
        int child;
        ushort peerPort;
        if (dualStack)
        {
            ubyte[16] peerIp6;
            while (tbl.acceptV6(tcpListenFd, child, peerIp6, peerPort) == SocketError.ok)
                if (!addEcho(child))
                    closeFd(child, nowMs, sink, ctx);
            while (tbl.acceptV6(httpListenFd, child, peerIp6, peerPort) == SocketError.ok)
                if (!addHttp(child))
                    closeFd(child, nowMs, sink, ctx);
            return;
        }
        ubyte[4] peerIp;
        while (tbl.accept(tcpListenFd, child, peerIp, peerPort) == SocketError.ok)
            if (!addEcho(child))
                closeFd(child, nowMs, sink, ctx);
        while (tbl.accept(httpListenFd, child, peerIp, peerPort) == SocketError.ok)
            if (!addHttp(child))
                closeFd(child, nowMs, sink, ctx);
    }

    void stepEcho(ulong nowMs, FrameSink sink, void* ctx)
    {
        foreach (k; 0 .. MAX_ECHO)
        {
            if (echoFds[k] < 0)
                continue;
            immutable int fd = echoFds[k];
            bool dead = false;
            size_t round;
            while (round < 8)
            {
                round += 1;
                size_t n;
                const SocketError e = tbl.recv(fd, scratch[], n);
                if (e == SocketError.ok && n > 0)
                {
                    echoBytes(fd, scratch[0 .. n], nowMs, sink, ctx);
                    continue;
                }
                if (e == SocketError.ok) // n == 0: peer FIN drained, EOF
                    dead = true;
                else if (e == SocketError.closed || e == SocketError.timeout
                        || e == SocketError.connRefused || e == SocketError.connReset
                        || e == SocketError.invalid)
                    dead = true;
                break;
            }
            if (dead)
            {
                echoFds[k] = -1;
                closeFd(fd, nowMs, sink, ctx);
            }
        }
    }

    void stepHttp(ulong nowMs, FrameSink sink, void* ctx)
    {
        foreach (k; 0 .. MAX_HTTP)
        {
            if (httpConns[k].fd < 0)
                continue;
            immutable int fd = httpConns[k].fd;
            bool dead = false, answered = false;
            size_t round;
            while (round < 4)
            {
                round += 1;
                size_t n;
                const SocketError e = tbl.recv(fd, scratch[], n);
                if (e == SocketError.ok && n > 0)
                {
                    immutable size_t room = RX_CAP - httpConns[k].rxLen;
                    immutable size_t take = n < room ? n : room;
                    httpConns[k].rx[httpConns[k].rxLen .. httpConns[k].rxLen + take]
                        = scratch[0 .. take];
                    httpConns[k].rxLen += take;
                    if (!httpConns[k].headerDone
                            && sawHeaderEnd(httpConns[k].rx[0 .. httpConns[k].rxLen]))
                    {
                        httpConns[k].headerDone = true;
                        echoBytes(fd, cast(const(ubyte)[]) HTTP_REPLY, nowMs, sink, ctx);
                        answered = true;
                        break;
                    }
                    continue;
                }
                if (e == SocketError.ok || e == SocketError.closed || e == SocketError.timeout
                        || e == SocketError.connRefused || e == SocketError.connReset
                        || e == SocketError.invalid)
                    dead = true;
                break;
            }
            if (answered || dead)
            {
                httpConns[k].fd = -1;
                closeFd(fd, nowMs, sink, ctx);
            }
        }
    }

    bool addEcho(int fd)
    {
        foreach (ref slot; echoFds)
        {
            if (slot < 0)
            {
                slot = fd;
                return true;
            }
        }
        return false;
    }

    bool addHttp(int fd)
    {
        foreach (ref HttpConn h; httpConns)
        {
            if (h.fd < 0)
            {
                h = HttpConn.init;
                h.fd = fd;
                return true;
            }
        }
        return false;
    }

    /// Drains data through send() until the ring refuses or the bytes
    /// are gone, sinking every emitted frame.
    void echoBytes(int fd, const(ubyte)[] data, ulong nowMs, FrameSink sink, void* ctx)
    {
        size_t off;
        while (off < data.length)
        {
            size_t written, txLen;
            const SocketError e = tbl.send(fd, data[off .. $], nowMs, tx[], written, txLen);
            if (txLen > 0)
                sink(tx[0 .. txLen], ctx);
            if (e != SocketError.ok || written == 0)
                break;
            off += written;
        }
    }

    void closeFd(int fd, ulong nowMs, FrameSink sink, void* ctx)
    {
        size_t txLen;
        tbl.close(fd, nowMs, tx[], txLen);
        if (txLen > 0)
            sink(tx[0 .. txLen], ctx);
    }
}

private bool sawHeaderEnd(const(ubyte)[] rx) pure @nogc nothrow
{
    if (rx.length < 4)
        return false;
    foreach (i; 0 .. rx.length - 3)
        if (rx[i] == '\r' && rx[i + 1] == '\n' && rx[i + 2] == '\r' && rx[i + 3] == '\n')
            return true;
    return false;
}

/// An Ethernet frame that carries IPv4 (a SYN that reached the wire).
/// An ARP request instead means the stack swallowed the SYN round.
private bool isIpv4Frame(const(ubyte)[] f) pure @nogc nothrow
{
    return f.length > 13 && f[12] == 0x08 && f[13] == 0x00;
}

/// Parses "connect <ip> <port>". On success reports the peer quad and
/// the offset of the remainder (the optional payload). Rejects short,
/// long, or malformed numbers.
private bool parseConnectCmd(const(ubyte)[] cmd, out ubyte[4] ip, out ushort port, out size_t dataOff) pure @nogc nothrow
{
    static immutable char[] head = "connect ";
    if (cmd.length < head.length || cast(const(char)[]) cmd[0 .. head.length] != head)
        return false;
    if (!parseIpPortTail(cmd[head.length .. $], ip, port, dataOff))
        return false;
    dataOff += head.length;
    return true;
}

private bool parseIpPortTail(const(ubyte)[] cmd, out ubyte[4] ip, out ushort port, out size_t dataOff) pure @nogc nothrow
{
    size_t i = 0;
    ubyte[4] octets;
    foreach (o; 0 .. 4)
    {
        uint v = 0;
        size_t digits;
        while (i < cmd.length && cmd[i] >= '0' && cmd[i] <= '9')
        {
            v = v * 10 + (cmd[i] - '0');
            digits += 1;
            i += 1;
            if (v > 255 || digits > 3)
                return false;
        }
        if (digits == 0)
            return false;
        octets[o] = cast(ubyte) v;
        if (o < 4 - 1)
        {
            if (i >= cmd.length || cmd[i] != '.')
                return false;
            i += 1;
        }
    }
    if (i >= cmd.length || cmd[i] != ' ')
        return false;
    i += 1;
    uint p = 0;
    size_t digits;
    while (i < cmd.length && cmd[i] >= '0' && cmd[i] <= '9')
    {
        p = p * 10 + (cmd[i] - '0');
        digits += 1;
        i += 1;
        if (p > 65535 || digits > 5)
            return false;
    }
    if (digits == 0 || p == 0)
        return false;
    ip = octets;
    port = cast(ushort) p;
    dataOff = i;
    return true;
}

unittest
{
    // The fixed reply carries its own length and closes the way the
    // service closes it.
    static assert(HTTP_REPLY[0 .. 17] == "HTTP/1.0 200 OK\r\n");
    static assert(HTTP_REPLY[17 .. 43] == "Content-Type: text/plain\r\n");
    static assert(HTTP_REPLY[43 .. 62] == "Content-Length: 9\r\n");
    static assert(HTTP_REPLY[$ - 9 .. $] == "netkraft\n");
    assert(sawHeaderEnd(cast(const(ubyte)[]) "GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
    assert(!sawHeaderEnd(cast(const(ubyte)[]) "GET / HTTP/1.1\r\n"));
}

@("control grammar: connect parses quad, port, and payload offset")
unittest
{
    ubyte[4] ip;
    ushort port;
    size_t off;
    assert(parseConnectCmd(cast(const(ubyte)[]) "connect 192.0.2.55 7 hello", ip, port, off));
    assert(ip == [192, 0, 2, 55] && port == 7 && off == 20);
    assert(parseConnectCmd(cast(const(ubyte)[]) "connect 10.0.2.2 9", ip, port, off));
    assert(ip == [10, 0, 2, 2] && port == 9 && off == 18 && off == "connect 10.0.2.2 9".length);
    // Every malformed command is rejected, not truncated.
    assert(!parseConnectCmd(cast(const(ubyte)[]) "close", ip, port, off));
    assert(!parseConnectCmd(cast(const(ubyte)[]) "connect", ip, port, off));
    assert(!parseConnectCmd(cast(const(ubyte)[]) "connect 10.0.2 80", ip, port, off));
    assert(!parseConnectCmd(cast(const(ubyte)[]) "connect 10.0.2. 80", ip, port, off));
    assert(!parseConnectCmd(cast(const(ubyte)[]) "connect 300.0.2.2 80", ip, port, off));
    assert(!parseConnectCmd(cast(const(ubyte)[]) "connect 10.0.2.2", ip, port, off));
    assert(!parseConnectCmd(cast(const(ubyte)[]) "connect 10.0.2.2 70000", ip, port, off));
    assert(!parseConnectCmd(cast(const(ubyte)[]) "connect 10.0.2.2 0", ip, port, off));
}
