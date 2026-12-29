/// micro HTTP responder for the host platform (the apex benchmark routes) [Ticket b726e4f015].
///
/// Serves the apex benchmark routes on port 3000 with the same
/// semantics as samples/micro-httpd/micro_httpd.c: HTTP/1.1
/// keep-alive, pipelined requests, three routes, byte-identical
/// replies. The app drives the same SocketTable as the fixed
/// responder in netkraft.plat.host.apps, so a run measures NetKraft
/// against the peer stack with no Unikraft and no QEMU in the path.
///
/// The connection table lives in module state, not in the caller's
/// frame: 768 slots cost about 1.5 MB and main() runs on a default
/// stack. Build with -d-version=NETKRAFT_SERVE_LIMITS so the stack
/// carries enough TCP descriptors for the wrk concurrency levels the
/// benchmark drives.
module netkraft.sample.micro_httpd;

import netkraft.meta.config : AppLimits, SocketLimits;
import netkraft.plat.host.runtime : FrameSink;
import netkraft.posix.socket;

@safe @nogc nothrow:

/// apex benchmark port. Matches samples/micro-httpd.
enum ushort MICRO_PORT = 3000;

private enum MAX_MICRO = 768; // accepted children: wrk c512 plus churn
private enum RX_CAP = 1600; // per-connection request room (C: REQ_BUF_SZ)
private enum REPLY_CAP = 256; // echo reply room (C: REPLY_BUF_SZ)
private enum MAX_ID_LEN = 128; // longest /user/:id id (C: MAX_ID_LEN)
private enum ACCEPT_ROUNDS = 8; // accepts per listener per step
private enum RECV_ROUNDS = 4; // recvs per connection per step

/// Replies match micro_httpd.c byte for byte.
enum string OK_REPLY = "HTTP/1.1 200 OK\r\n" ~ "Content-Length: 0\r\n"
    ~ "Connection: keep-alive\r\n\r\n";
enum string NOT_FOUND_REPLY = "HTTP/1.1 404 Not Found\r\n"
    ~ "Content-Length: 9\r\n" ~ "Connection: keep-alive\r\n\r\n" ~ "not found";
enum string BAD_REQUEST_REPLY = "HTTP/1.1 400 Bad Request\r\n"
    ~ "Content-Length: 11\r\n" ~ "Connection: close\r\n\r\n" ~ "bad request";

/// One accepted connection: a gather buffer, one pending reply, and
/// the close-after-flush flag. The pending reply may point into
/// reply for echo bodies or into one of the static strings.
struct MicroConn
{
@safe @nogc nothrow:
    int fd = -1;
    ubyte[RX_CAP] rx;
    size_t rxLen;
    ubyte[REPLY_CAP] reply;
    const(ubyte)[] pend;
    size_t pendOff;
    bool closeAfter;
}

/// Module state so the table never lands on main()'s stack. No
/// `= void`: the slots need their fd = -1 initial values.
__gshared MicroConn[MAX_MICRO] g_microConns;

struct MicroServer(SocketLimits L = AppLimits)
{
@safe @nogc nothrow:
    SocketTableT!L* tbl;
    int listenFd = -1;
    // Diagnostics counters for --stats: accepted children and closed
    // connections since boot. [Ticket 4cc35e1a32]
    size_t statAccepts;
    size_t statCloses;
    // Pump-outcome counters for --stats: which recv arm the loop
    // takes each round. [Ticket 4cc35e1a32]
    size_t statData;
    size_t statEof;
    size_t statErrClosed;
    size_t statWait;
    size_t statTimeout;
    size_t statReset;
    // Per-code histogram of every recv outcome (SocketError ordinal).
    size_t[16] statRecvCodes;

    /// Accepted children currently open in the connection table.
    size_t live() const @trusted
    {
        size_t n;
        foreach (ref const MicroConn c; g_microConns)
            if (c.fd >= 0)
                n += 1;
        return n;
    }

    /// Diagnostics: classify live slots. noStack: the descriptor no
    /// longer resolves (stack released it). closed: resolves to a
    /// detached CLOSED slot. pendStuck: a queued reply never drained.
    /// rxWait: plain read-wait. [Ticket 4cc35e1a32]
    void diag(out size_t noStack, out size_t closed, out size_t pendStuck, out size_t rxWait) const @trusted
    {
        noStack = 0;
        closed = 0;
        pendStuck = 0;
        rxWait = 0;
        foreach (ref const MicroConn c; g_microConns)
        {
            if (c.fd < 0)
                continue;
            TcpState st;
            if (!tbl.stateOf(c.fd, st))
                noStack += 1;
            else if (st == TcpState.CLOSED)
                closed += 1;
            if (c.pend.length > 0)
                pendStuck += 1;
            else if (c.fd >= 0 && tbl.stateOf(c.fd, st) && st != TcpState.CLOSED)
                rxWait += 1;
        }
    }

    /// Creates and binds the :3000 listener. Call after link().
    bool setup(SocketTableT!L* t)
    {
        static immutable ubyte[4] anyIp = [0, 0, 0, 0];
        tbl = t;
        listenFd = tbl.socket(SocketType.stream);
        if (listenFd < 0 || tbl.bind(listenFd, anyIp, MICRO_PORT) != SocketError.ok)
            return false;
        return tbl.listen(listenFd, 256) == SocketError.ok;
    }

    /// Advances every connection by one poll round at time nowMs.
    /// Trusted: the only escape is reading module __gshared state.
    void step(ulong nowMs, FrameSink sink, void* ctx) @trusted
    {
        ubyte[2048] tx;
        acceptChildren(nowMs, sink, ctx);
        foreach (ref MicroConn c; g_microConns)
        {
            if (c.fd < 0)
                continue;
            immutable int fd = c.fd;
            bool dead = false;
            if (c.pend.length > 0 && !flush(fd, c, nowMs, tx, sink, ctx))
                dead = true;
            if (!dead)
                dead = !pumpRequest(fd, c, nowMs, tx, sink, ctx);
            // The runner blocks in poll() between steps, so a queued
            // reply must go out inside this step: no inbound packet
            // arrives to wake it. micro_httpd writes in the readable
            // callback for the same reason.
            if (!dead && c.pend.length > 0 && !flush(fd, c, nowMs, tx, sink, ctx))
                dead = true;
            if (c.pend.length == 0 && c.closeAfter)
                dead = true;
            if (dead)
            {
                statCloses += 1;
                c = MicroConn.init;
                closeFd(fd, nowMs, tx, sink, ctx);
            }
        }
    }

private:
    void acceptChildren(ulong nowMs, FrameSink sink, void* ctx)
    {
        ubyte[2048] tx;
        size_t round;
        while (round < ACCEPT_ROUNDS)
        {
            round += 1;
            int child;
            ubyte[4] peerIp;
            ushort peerPort;
            if (tbl.accept(listenFd, child, peerIp, peerPort) != SocketError.ok)
                return;
            if (!addConn(child))
                closeFd(child, nowMs, tx, sink, ctx);
            else
                statAccepts += 1;
        }
    }

    bool addConn(int fd) @trusted
    {
        foreach (ref MicroConn c; g_microConns)
        {
            if (c.fd < 0)
            {
                c = MicroConn.init; // resets buffers: cheap enough per accept
                c.fd = fd;
                return true;
            }
        }
        return false;
    }

    /// Writes pending reply bytes until the stack stops accepting
    /// them. Reports false when the connection is gone.
    bool flush(int fd, ref MicroConn c, ulong nowMs, ref ubyte[2048] tx, FrameSink sink, void* ctx)
    {
        while (c.pendOff < c.pend.length)
        {
            size_t written, txLen;
            const SocketError e = tbl.send(fd, c.pend[c.pendOff .. $], nowMs,
                    tx[], written, txLen);
            if (txLen > 0)
                sink(tx[0 .. txLen], ctx);
            if (e != SocketError.ok && e != SocketError.wouldBlock)
                return false; // gone or latched: retrying cannot help
            if (written == 0) // window full: retry the rest on the next step
                return true;
            c.pendOff += written;
        }

        c.pend = null;
        c.pendOff = 0;
        return true;
    }

    /// Parses one complete request per call and queues its reply. A
    /// pending reply blocks parsing, mirroring micro_httpd.c. Reports
    /// false when the connection is dead.
    bool pumpRequest(int fd, ref MicroConn c, ulong nowMs, ref ubyte[2048] tx,
            FrameSink sink, void* ctx)
    {
        size_t round;
        while (round < RECV_ROUNDS)
        {
            round += 1;
            if (c.pend.length > 0)
                return true; // drain the pending reply before parsing
            size_t n;
            const SocketError e = tbl.recv(fd, c.rx[c.rxLen .. $], n);
            statRecvCodes[cast(int) e] += 1;
            if (e == SocketError.ok && n > 0)
            {
                statData += 1;
                c.rxLen += n;
                const(ubyte)[] block = headerBlock(c.rx[0 .. c.rxLen]);
                if (block.length == 0)
                {
                    if (c.rxLen == RX_CAP) // header overflow
                    {
                        queue(c, cast(const(ubyte)[]) BAD_REQUEST_REPLY);
                        c.closeAfter = true; // like micro_httpd: close after 400
                        return true;
                    }
                    continue;
                }
                routeBlock(block, c, nowMs);
                compact(c, block.length + 4);
                return true;
            }
            if (e == SocketError.ok) // n == 0: peer FIN, EOF
            {
                statEof += 1;
                return false;
            }
            if (e == SocketError.wouldBlock)
            {
                statWait += 1; // open and quiet: retry next step
                return true;
            }
            if (e == SocketError.timeout)
                statTimeout += 1;
            else if (e == SocketError.connReset)
                statReset += 1;
            else
                statErrClosed += 1;
            // Terminal outcomes: closed, refused, invalid, timeout, and
            // the latched connReset. The stack repeats the latched codes
            // until close, so retrying them never ends: this was the
            // leak of detached slots spinning at 200 rounds/second.
            // [Ticket 4cc35e1a32]
            return false;
        }
        return true;
    }

    /// Routes a header block ending at the blank line. The block
    /// excludes the trailing CRLF CRLF. Echo replies build into
    /// conn.reply before the caller compacts the request buffer.
    void routeBlock(const(ubyte)[] block, ref MicroConn c, ulong)
    {
        closeFlag(block, c);
        if (block.length < 5)
        {
            queue(c, cast(const(ubyte)[]) NOT_FOUND_REPLY);
            return;
        }
        if (startsWith(block, "GET "))
        {
            const(ubyte)[] rest = block[4 .. $];
            size_t sp;
            if (!findByte(rest, ' ', sp))
            {
                queue(c, cast(const(ubyte)[]) BAD_REQUEST_REPLY);
                return;
            }
            const(ubyte)[] path = rest[0 .. sp];
            if (path.length == 1 && path[0] == '/')
            {
                queue(c, cast(const(ubyte)[]) OK_REPLY);
                return;
            }
            if (path.length > 6 && startsWith(path, "/user/"))
            {
                const(ubyte)[] id = path[6 .. $];
                size_t slash;
                if (findByte(id, '/', slash) || id.length > MAX_ID_LEN || id.length > REPLY_CAP - 64)
                {
                    queue(c, cast(const(ubyte)[]) NOT_FOUND_REPLY);
                    return;
                }
                size_t hlen = writeEchoHeader(c.reply, id.length);
                if (hlen == 0 || hlen + id.length > REPLY_CAP)
                {
                    queue(c, cast(const(ubyte)[]) NOT_FOUND_REPLY);
                    return;
                }
                c.reply[hlen .. hlen + id.length] = id;
                queue(c, c.reply[0 .. hlen + id.length]);
                return;
            }
            queue(c, cast(const(ubyte)[]) NOT_FOUND_REPLY);
            return;
        }
        if (startsWith(block, "POST /user "))
        {
            queue(c, cast(const(ubyte)[]) OK_REPLY);
            return;
        }
        queue(c, cast(const(ubyte)[]) NOT_FOUND_REPLY);
    }

    void closeFlag(const(ubyte)[] block, ref MicroConn c)
    {
        c.closeAfter = contains(block, "Connection: close");
    }

    void queue(ref MicroConn c, const(ubyte)[] resp)
    {
        c.pend = resp;
        c.pendOff = 0;
    }

    /// Drops the consumed request (header block plus its blank line)
    /// and keeps any pipelined bytes for the next call.
    void compact(ref MicroConn c, size_t consumed)
    {
        c.rx[0 .. c.rxLen - consumed] = c.rx[consumed .. c.rxLen];
        c.rxLen -= consumed;
    }

    void closeFd(int fd, ulong nowMs, ref ubyte[2048] tx, FrameSink sink, void* ctx)
    {
        size_t txLen;
        tbl.close(fd, nowMs, tx[], txLen);
        if (txLen > 0)
            sink(tx[0 .. txLen], ctx);
    }
}

/// Returns the header block ending before the blank line, or an empty
/// slice while the terminator is still missing.
private const(ubyte)[] headerBlock(const(ubyte)[] rx) pure nothrow @nogc @safe
{
    if (rx.length < 4)
        return null;
    foreach (i; 0 .. rx.length - 3)
        if (rx[i] == '\r' && rx[i + 1] == '\n' && rx[i + 2] == '\r' && rx[i + 3] == '\n')
            return rx[0 .. i];
    return null;
}

private bool findByte(const(ubyte)[] hay, ubyte needle, out size_t at) pure nothrow @nogc @safe
{
    foreach (i, b; hay)
        if (b == needle)
        {
            at = i;
            return true;
        }
    return false;
}

private bool startsWith(const(ubyte)[] hay, const(char)[] needle) pure nothrow @nogc @safe
{
    return hay.length >= needle.length && hay[0 .. needle.length] == cast(const(ubyte)[]) needle;
}

private bool contains(const(ubyte)[] hay, const(char)[] needle) pure nothrow @nogc @safe
{
    auto key = cast(const(ubyte)[]) needle;
    if (key.length > hay.length)
        return false;
    foreach (i; 0 .. hay.length - key.length + 1)
        if (hay[i .. i + key.length] == key)
            return true;
    return false;
}

/// Writes the echo header into buf and reports its length. Returns 0
/// when the decimal length would not fit.
private size_t writeEchoHeader(ref ubyte[REPLY_CAP] buf, size_t bodyLen) pure nothrow @nogc @safe
{
    static immutable char[] head = "HTTP/1.1 200 OK\r\nContent-Length: ";
    static immutable char[] tail = "\r\nConnection: keep-alive\r\n\r\n";
    ubyte[10] digits;
    size_t nd;
    size_t v = bodyLen;
    do
    {
        digits[nd] = cast(ubyte)('0' + v % 10);
        nd += 1;
        v /= 10;
    }
    while (v > 0);
    immutable size_t total = head.length + nd + tail.length;
    if (total > buf.length)
        return 0;
    buf[0 .. head.length] = cast(const(ubyte)[]) head;
    size_t o = head.length;
    foreach_reverse (d; digits[0 .. nd])
    {
        buf[o] = d;
        o += 1;
    }
    buf[o .. o + tail.length] = cast(const(ubyte)[]) tail;
    return total;
}

@trusted unittest
{
    // Every slot must read as free; a `= void` table would read 0.
    foreach (ref MicroConn c; g_microConns)
        assert(c.fd == -1);
    // Replies match micro_httpd.c byte for byte.
    assert(OK_REPLY == "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" ~ "Connection: keep-alive\r\n\r\n");
    assert(NOT_FOUND_REPLY[$ - 9 .. $] == "not found");
    assert(BAD_REQUEST_REPLY[$ - 11 .. $] == "bad request");
    // headerBlock waits for the blank line and excludes it.
    assert(headerBlock(cast(const(ubyte)[]) "GET / HTTP/1.1\r\nHost: x") == null);
    auto blk = headerBlock(cast(const(ubyte)[]) "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    assert(blk == cast(const(ubyte)[]) "GET / HTTP/1.1\r\nHost: x");
    // The echo header spells the body length in decimal.
    ubyte[REPLY_CAP] buf;
    immutable size_t n = writeEchoHeader(buf, 5);
    assert(buf[0 .. n] == cast(const(ubyte)[])(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n" ~ "Connection: keep-alive\r\n\r\n"));
}
