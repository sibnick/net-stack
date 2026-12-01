/// Services under test for the external wire harness (ticket
/// 729b145583). One step() call advances TCP echo (port 7), UDP echo
/// (port 7), and a minimal HTTP responder (port 80) over the shared
/// SocketTable. Every call is nonblocking, matching the shim: the
/// runner drives step() from its loop with the virtual clock.
///
/// The HTTP responder answers one request per connection with a
/// fixed 200 response, then closes. That is enough for the tcpreq
/// ALP probes: a status line, headers, a body, and a clean FIN.
module netkraft.conformance.tapnet.services;

import netkraft.posix.socket;

@safe @nogc nothrow:

/// Fixed listener ports named in the Phase 7 plan.
enum ushort TCP_ECHO_PORT = 7;
enum ushort UDP_ECHO_PORT = 7;
enum ushort HTTP_PORT = 80;

/// Frames a service call emits go to the sink (the mediator).
/// The sink is @trusted so harness code can bridge C fds through a
/// pointer context; services only call through it.
alias FrameSink = void function(const(ubyte)[] frame, void* ctx) @trusted @nogc nothrow;

/// HTTP/1.0 fixed response. Connection: close matches the close()
/// the service issues right after the reply drains.
enum string HTTP_REPLY = "HTTP/1.0 200 OK\r\n" ~ "Content-Type: text/plain\r\n"
    ~ "Content-Length: 9\r\n" ~ "Connection: close\r\n" ~ "\r\n" ~ "netkraft\n";

private enum MAX_ECHO = 6; // accepted echo children
private enum MAX_HTTP = 3; // accepted HTTP children
private enum RX_CAP = 2048; // per-connection HTTP gather room

private struct HttpConn
{
@safe @nogc nothrow:
    int fd = -1;
    ubyte[RX_CAP] rx;
    size_t rxLen;
    bool headerDone;
}

struct Services
{
@safe @nogc nothrow:
    SocketTable* tbl;
    int tcpListenFd = -1;
    int udpFd = -1;
    int httpListenFd = -1;
    int[MAX_ECHO] echoFds = -1;
    HttpConn[MAX_HTTP] httpConns;

private:
    ubyte[1518] tx;
    ubyte[2048] scratch;
    // One pending UDP reply while ARP resolves the peer.
    ubyte[4] udpPeerIp;
    ushort udpPeerPort;
    ubyte[512] udpPeerData;
    size_t udpPeerLen;
    bool udpPending;

public:
    /// Creates and binds the three listeners. Call after link().
    bool setup(SocketTable* t)
    {
        static immutable ubyte[4] anyIp = [0, 0, 0, 0];
        tbl = t;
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
        return true;
    }

    /// Advances every service by one poll round at virtual time nowMs.
    void step(ulong nowMs, FrameSink sink, void* ctx)
    {
        stepUdp(nowMs, sink, ctx);
        stepAccepts(nowMs, sink, ctx);
        stepEcho(nowMs, sink, ctx);
        stepHttp(nowMs, sink, ctx);
    }

private:
    void stepUdp(ulong nowMs, FrameSink sink, void* ctx)
    {
        if (!udpPending)
        {
            size_t n;
            ubyte[4] src;
            ushort port;
            const SocketError re = tbl.recvFrom(udpFd, scratch[], n, src, port);
            if (re != SocketError.ok || n == 0)
                return;
            udpPeerIp = src;
            udpPeerPort = port;
            udpPeerLen = n < udpPeerData.length ? n : udpPeerData.length;
            udpPeerData[0 .. udpPeerLen] = scratch[0 .. udpPeerLen];
            udpPending = true;
        }
        size_t written, txLen;
        const SocketError se = tbl.sendTo(udpFd, udpPeerIp, udpPeerPort,
                udpPeerData[0 .. udpPeerLen], nowMs, tx[], written, txLen);
        if (txLen > 0)
            sink(tx[0 .. txLen], ctx);
        if (se == SocketError.ok)
            udpPending = false; // wouldBlock keeps the reply queued
    }

    void stepAccepts(ulong nowMs, FrameSink sink, void* ctx)
    {
        int child;
        ubyte[4] peerIp;
        ushort peerPort;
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
                        || e == SocketError.connRefused || e == SocketError.invalid)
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
                        || e == SocketError.connRefused || e == SocketError.invalid)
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
