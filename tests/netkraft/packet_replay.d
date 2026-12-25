/// Deterministic packet-level replay harness (ticket 5ecd91629c). Each
/// file under tests/packets is a wire-frame scenario: interface setup,
/// direction-tagged frames, a fixed virtual clock, socket calls, and
/// byte-exact expectations. The harness replays the frames through the
/// real Ipv4Stack into the posix SocketTable with a scripted peer, then
/// checks socket results, readiness transitions, TCP state progression,
/// and every emitted frame byte-exactly.
///
/// Derivation independence: the committed expected bytes come from
/// tools/reference/pktref.py, which derives them from RFC 793/768/792/
/// 1071 arithmetic plus constants pinned in the D sources. This program
/// never supplies them; `make test` re-derives the files and refuses a
/// paste-in of captured D output. The scenarios exercise the BSD
/// sequencer path in netkraft.posix.socket that the Netsem traces
/// cannot cover: the pinned Lem has no executable output-segment rule.
///
/// Trace grammar: see tools/reference/pktref.py (single source for the
/// format). Lines are directives or checks; '#' starts a comment.
module netkraft.packet_replay;

import core.stdc.stdio : printf;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp.endpoint : TcpEndpoint;
import netkraft.net.udp.endpoint : UdpEndpoint;
import netkraft.posix.socket;

@safe @nogc nothrow:

private enum string[] PACKET_TRACES = [
        import("tests/packets/tcp_wire.pkt"), import("tests/packets/tcp_rst.pkt"),
        import("tests/packets/tcp_rexmt.pkt"),
        import("tests/packets/tcp_persist.pkt"),
        import("tests/packets/tcp_keepalive.pkt"),
        import("tests/packets/udp_wire.pkt"),
        import("tests/packets/tcp_timewait.pkt"),
    ];

// ---------------------------------------------------------------------------
// Lexical helpers (no allocation: fixed buffers and slices only)
// ---------------------------------------------------------------------------

private int xdigit(dchar c) pure @nogc nothrow
{
    if (c >= '0' && c <= '9')
        return cast(int) c - '0';
    if (c >= 'a' && c <= 'f')
        return cast(int) c - 'a' + 10;
    return -1;
}

/// Split one line into at most 12 whitespace-separated tokens. A token
/// that starts with a double quote swallows to the closing quote and
/// keeps both quotes.
private int tokenize(string line, ref string[12] tok) pure @nogc nothrow
{
    int n = 0;
    size_t i = 0;
    while (i < line.length && n < tok.length)
    {
        while (i < line.length && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r'))
            i += 1;
        if (i >= line.length)
            break;
        if (line[i] == '"')
        {
            size_t start = i;
            i += 1;
            while (i < line.length && line[i] != '"')
                i += 1;
            if (i < line.length)
                i += 1;
            tok[n] = line[start .. i];
        }
        else
        {
            size_t start = i;
            while (i < line.length && line[i] != ' ' && line[i] != '\t' && line[i] != '\r')
                i += 1;
            tok[n] = line[start .. i];
        }
        n += 1;
    }
    return n;
}

private bool parseIp(string s, out ubyte[4] ip) pure @nogc nothrow
{
    size_t part = 0, val = 0, i = 0;
    while (true)
    {
        if (i >= s.length || part == 4)
            return false;
        val = 0;
        size_t j = i;
        while (j < s.length && s[j] != '.')
            j += 1;
        if (j == i || j > i + 3)
            return false;
        foreach (k; i .. j)
        {
            if (s[k] < '0' || s[k] > '9')
                return false;
            val = val * 10 + (s[k] - '0');
            if (val > 255)
                return false;
        }
        ip[part] = cast(ubyte) val;
        part += 1;
        i = j + 1;
        if (j == s.length)
            break;
    }
    return part == 4;
}

private bool parseMac(string s, out ubyte[6] mac) pure @nogc nothrow
{
    if (s.length != 17)
        return false;
    foreach (k; 0 .. 6)
    {
        int hi = xdigit(s[3 * k]), lo = xdigit(s[3 * k + 1]);
        if (hi < 0 || lo < 0 || (k < 5 && s[3 * k + 2] != ':'))
            return false;
        mac[k] = cast(ubyte)((hi << 4) | lo);
    }
    return true;
}

/// Decode contiguous lowercase hex. Returns the byte count, 0 on any
/// malformed or oversized input.
private size_t parseHex(string s, ubyte[] buf) pure @nogc nothrow
{
    if (s.length == 0 || (s.length & 1) != 0 || s.length / 2 > buf.length)
        return 0;
    ubyte[] ob = buf[0 .. s.length / 2];
    foreach (k, ref b; ob)
    {
        int hi = xdigit(s[2 * k]), lo = xdigit(s[2 * k + 1]);
        if (hi < 0 || lo < 0)
            return 0;
        b = cast(ubyte)((hi << 4) | lo);
    }
    return ob.length;
}

private long parseLong(string s) pure @nogc nothrow
{
    if (s.length == 0)
        return -1;
    long v = 0;
    foreach (c; s)
    {
        if (c < '0' || c > '9')
            return -1;
        v = v * 10 + (c - '0');
    }
    return v;
}

/// Payload token: "ascii" or x:HEX. ok=false on a malformed token.
private size_t parseData(string tok, ubyte[] buf, out bool ok) pure @nogc nothrow
{
    ok = false;
    if (tok.length >= 2 && tok[0] == '"' && tok[$ - 1] == '"')
    {
        string body = tok[1 .. $ - 1];
        if (body.length > buf.length)
            return 0;
        foreach (k, c; body)
            buf[k] = cast(ubyte) c; // trace payloads are ASCII
        ok = true;
        return
        body.length;
    }
    if (tok.length >= 2 && tok[0] == 'x' && tok[1] == ':')
    {
        size_t n = parseHex(tok[2 .. $], buf);
        ok = n > 0 || tok.length == 2;
        return n;
    }
    return 0;
}

private bool errName(string s, out SocketError e) pure @nogc nothrow
{
    if (s == "ok")
        e = SocketError.ok;
    else if (s == "wouldBlock")
        e = SocketError.wouldBlock;
    else if (s == "closed")
        e = SocketError.closed;
    else if (s == "connRefused")
        e = SocketError.connRefused;
    else if (s == "timeout")
        e = SocketError.timeout;
    else if (s == "invalid")
        e = SocketError.invalid;
    else if (s == "full")
        e = SocketError.full;
    else if (s == "messageTooBig")
        e = SocketError.messageTooBig;
    else if (s == "addrInUse")
        e = SocketError.addrInUse;
    else if (s == "connReset")
        e = SocketError.connReset;
    else
        return false;
    return true;
}

private bool stateName(string s, out TcpState st, out bool none) pure @nogc nothrow
{
    none = s == "none";
    if (none)
        return true;
    if (s == "closed")
        st = TcpState.CLOSED;
    else if (s == "listen")
        st = TcpState.LISTEN;
    else if (s == "synSent")
        st = TcpState.SYN_SENT;
    else if (s == "synRcvd")
        st = TcpState.SYN_RECEIVED;
    else if (s == "established")
        st = TcpState.ESTABLISHED;
    else if (s == "finWait1")
        st = TcpState.FIN_WAIT_1;
    else if (s == "finWait2")
        st = TcpState.FIN_WAIT_2;
    else if (s == "closing")
        st = TcpState.CLOSING;
    else if (s == "closeWait")
        st = TcpState.CLOSE_WAIT;
    else if (s == "lastAck")
        st = TcpState.LAST_ACK;
    else
        return false;
    return true;
}

private string errText(SocketError e) pure @nogc nothrow
{
    final switch (e)
    {
    case SocketError.ok:
        return "ok";
    case SocketError.wouldBlock:
        return "wouldBlock";
    case SocketError.closed:
        return "closed";
    case SocketError.connRefused:
        return "connRefused";
    case SocketError.timeout:
        return "timeout";
    case SocketError.invalid:
        return "invalid";
    case SocketError.full:
        return "full";
    case SocketError.messageTooBig:
        return "messageTooBig";
    case SocketError.addrInUse:
        return "addrInUse";
    case SocketError.connReset:
        return "connReset";
    }
}

private string stateText(TcpState st) pure @nogc nothrow
{
    final switch (st)
    {
    case TcpState.CLOSED:
        return "closed";
    case TcpState.LISTEN:
        return "listen";
    case TcpState.SYN_SENT:
        return "synSent";
    case TcpState.SYN_RECEIVED:
        return "synRcvd";
    case TcpState.ESTABLISHED:
        return "established";
    case TcpState.FIN_WAIT_1:
        return "finWait1";
    case TcpState.FIN_WAIT_2:
        return "finWait2";
    case TcpState.CLOSING:
        return "closing";
    case TcpState.CLOSE_WAIT:
        return "closeWait";
    case TcpState.LAST_ACK:
        return "lastAck";
    case TcpState.TIME_WAIT:
        return "timeWait";
    }
}

// ---------------------------------------------------------------------------
// Replay engine
// ---------------------------------------------------------------------------

private struct Replay
{
    Ipv4Stack stack;
    UdpEndpoint udp;
    TcpEndpoint tcp;
    SocketTable tbl;
    SocketError lastErr; // result of the last call
    int lastSocketFd = -1;
    int lastAcceptFd = -1;
    ubyte[4] lastAcceptIp;
    ushort lastAcceptPort;
    size_t lastWritten;
    ubyte[2048] lastRead;
    size_t lastReadN;
    ubyte[4] lastSrcIp;
    ushort lastSrcPort;
    ubyte[1514] lastTx; // frame emitted by the last action
    size_t lastTxLen;
    size_t checks;
    size_t traceIdx;
    size_t lineNo;
    string lastLine;

    /// One failing check prints the trace line and detail, then asserts.
    void fail(string detail) @trusted @nogc nothrow
    {
        printf("packet-replay: trace %d line %d failed: %.*s\n", cast(int) traceIdx,
                cast(int) lineNo, cast(int) lastLine.length, lastLine.ptr);
        printf("  detail: %.*s\n", cast(int) detail.length, detail.ptr);
        assert(false);
    }

    void expect(bool cond, string detail) @safe @nogc nothrow
    {
        checks += 1;
        if (!cond)
            fail(detail);
    }

    /// Byte-exact compare of the frame the last action emitted.
    void expectFrame(string detailTag, const(ubyte)[] want) @trusted @nogc nothrow
    {
        checks += 1;
        if (lastTxLen == want.length && lastTx[0 .. want.length] == want)
            return;
        printf("packet-replay: trace %d line %d frame mismatch (%.*s): got %d bytes, want %d bytes\n",
                cast(int) traceIdx, cast(int) lineNo, cast(int) detailTag.length,
                detailTag.ptr, cast(int) lastTxLen, cast(int) want.length);
        size_t k;
        while (k < lastTxLen && k < want.length && lastTx[k] == want[k])
            k += 1;
        printf("  first difference at byte %d: got %02x want %02x\n",
                cast(int) k, k < lastTxLen ? lastTx[k] : 0, k < want.length ? want[k] : 0);
        printf("  got:  ");
        foreach (b; lastTx[0 .. lastTxLen < 48 ? lastTxLen: 48])
            printf("%02x", b);
        printf("\n  want: ");
        foreach (b; want[0 .. want.length < 48 ? want.length: 48])
            printf("%02x", b);
        printf("\n");
        assert(false);
    }

    /// One trace file, start to finish. Throws on the first failed check.
    void run(size_t idx, string text) @safe @nogc nothrow
    {
        traceIdx = idx;
        lineNo = 0;
        size_t start = 0;
        while (true)
        {
            lineNo += 1;
            size_t nl = start;
            while (nl < text.length && text[nl] != '\n')
                nl += 1;
            process(text[start .. nl]);
            if (nl == text.length)
                return;
            start = nl + 1;
        }
    }

    private void process(string rawLine) @safe @nogc nothrow
    {
        lastLine = rawLine;
        if (rawLine.length == 0 || rawLine[0] == '#')
            return;
        string[12] tok;
        int n = tokenize(rawLine, tok);
        if (n == 0)
            return;
        string cmd = tok[0];

        if (cmd == "host")
        {
            expect(n == 5, "host wants ip netmask gw mac");
            Ipv4Config cfg;
            expect(parseIp(tok[1], cfg.localIp), "bad local ip");
            expect(parseIp(tok[2], cfg.netmask), "bad netmask");
            expect(parseIp(tok[3], cfg.gateway), "bad gateway");
            expect(parseMac(tok[4], cfg.localMac), "bad mac");
            expect(stack.init(cfg), "stack init failed");
            expect(tbl.link(&stack, &udp, &tcp), "table link failed");
        }
        else if (cmd == "seed")
        {
            expect(n == 3 || n == 4, "seed wants ip mac [ms]");
            ubyte[4] ip;
            ubyte[6] mac;
            expect(parseIp(tok[1], ip) && parseMac(tok[2], mac), "bad seed");
            stack.arp.update(ip, mac, n == 4 ? parseMs(tok[3]) : 1);
        }
        else if (cmd == "socket")
        {
            expect(n == 2, "socket wants a type");
            expect(tok[1] == "dgram" || tok[1] == "stream", "bad socket type");
            lastSocketFd = tbl.socket(tok[1] == "dgram" ? SocketType.dgram : SocketType.stream);
        }
        else if (cmd == "bind")
        {
            expect(n == 4, "bind wants fd ip port");
            ubyte[4] ip;
            long p = parseLong(tok[3]);
            expect(parseIp(tok[2], ip) && p >= 0 && p <= 65535, "bad bind addr");
            lastErr = tbl.bind(cast(int) parseLong(tok[1]), ip, cast(ushort) p);
        }
        else if (cmd == "listen")
        {
            expect(n == 3, "listen wants fd backlog");
            lastErr = tbl.listen(cast(int) parseLong(tok[1]), cast(int) parseLong(tok[2]));
        }
        else if (cmd == "connect")
        {
            expect(n == 5, "connect wants fd ip port ms");
            ubyte[4] ip;
            long p = parseLong(tok[3]);
            long ms = parseLong(tok[4]);
            expect(parseIp(tok[2], ip) && p >= 0 && p <= 65535 && ms >= 0, "bad connect target");
            lastErr = tbl.connect(cast(int) parseLong(tok[1]), ip,
                    cast(ushort) p, cast(ulong) ms, lastTx[], lastTxLen);
        }
        else if (cmd == "connectpoll")
        {
            expect(n == 3, "connectpoll wants fd ms");
            lastErr = tbl.connectPoll(cast(int) parseLong(tok[1]),
                    parseMs(tok[2]), lastTx[], lastTxLen);
        }
        else if (cmd == "send")
        {
            expect(n == 4, "send wants fd data ms");
            ubyte[2048] data;
            bool ok;
            size_t dn = parseData(tok[2], data[], ok);
            expect(ok, "bad send payload");
            lastErr = tbl.send(cast(int) parseLong(tok[1]), data[0 .. dn],
                    parseMs(tok[3]), lastTx[], lastWritten, lastTxLen);
        }
        else if (cmd == "sendto")
        {
            expect(n == 6, "sendto wants fd ip port data ms");
            ubyte[4] ip;
            ubyte[2048] data;
            bool ok;
            size_t dn = parseData(tok[4], data[], ok);
            long p = parseLong(tok[3]);
            expect(parseIp(tok[2], ip) && p >= 0 && p <= 65535 && ok, "bad sendto target");
            lastErr = tbl.sendTo(cast(int) parseLong(tok[1]), ip, cast(ushort) p,
                    data[0 .. dn], parseMs(tok[5]), lastTx[], lastWritten, lastTxLen);
        }
        else if (cmd == "recv")
        {
            expect(n == 2, "recv wants fd");
            lastErr = tbl.recvFrom(cast(int) parseLong(tok[1]), lastRead[],
                    lastReadN, lastSrcIp, lastSrcPort);
        }
        else if (cmd == "recvfrom")
        {
            expect(n == 2, "recvfrom wants fd");
            lastErr = tbl.recvFrom(cast(int) parseLong(tok[1]), lastRead[],
                    lastReadN, lastSrcIp, lastSrcPort);
        }
        else if (cmd == "close")
        {
            expect(n == 3, "close wants fd ms");
            lastErr = tbl.close(cast(int) parseLong(tok[1]), parseMs(tok[2]), lastTx[], lastTxLen);
        }
        else if (cmd == "accept")
        {
            expect(n == 2, "accept wants fd");
            lastErr = tbl.accept(cast(int) parseLong(tok[1]), lastAcceptFd,
                    lastAcceptIp, lastAcceptPort);
        }
        else if (cmd == "ingest")
        {
            expect(n == 3, "ingest wants ms frame-hex");
            ubyte[1514] rx;
            size_t flen = parseHex(tok[2], rx[]);
            expect(flen > 0, "bad inbound frame hex");
            lastTxLen = tbl.ingest(rx[0 .. flen], parseMs(tok[1]), lastTx[]);
        }
        else if (cmd == "timeout")
        {
            expect(n == 4, "timeout wants ms limit want-n");
            size_t got = tbl.connectTimeout(parseMs(tok[1]), parseMs(tok[2]));
            long want = parseLong(tok[3]);
            expect(want >= 0 && got == cast(size_t) want, "timeout sweep count");
        }
        else if (cmd == "tick")
        {
            expect(n == 3, "tick wants ms want-fired");
            size_t fired = tbl.tickTimers(parseMs(tok[1]), lastTx[], lastTxLen);
            long want = parseLong(tok[2]);
            expect(want >= 0 && fired == cast(size_t) want, "timer firing count");
        }
        // -- checks ---------------------------------------------------
        else if (cmd == "err")
        {
            SocketError e;
            expect(n == 2 && errName(tok[1], e), "bad error name");
            expect(lastErr == e, errText(lastErr));
        }
        else if (cmd == "written")
        {
            expect(n == 2, "written wants n");
            long v = parseLong(tok[1]);
            expect(v >= 0 && lastWritten == cast(size_t) v, "byte count");
        }
        else if (cmd == "read")
        {
            expect(n == 3, "read wants n data");
            ubyte[2048] want;
            bool ok;
            size_t wn = parseData(tok[2], want[], ok);
            long v = parseLong(tok[1]);
            expect(ok && v >= 0 && lastReadN == cast(size_t) v && wn == lastReadN
                    && lastRead[0 .. wn] == want[0 .. wn], "payload");
        }
        else if (cmd == "src")
        {
            expect(n == 3, "src wants ip port");
            ubyte[4] ip;
            long p = parseLong(tok[2]);
            expect(parseIp(tok[1], ip) && p >= 0 && p <= 65535, "bad src");
            expect(lastSrcIp == ip && lastSrcPort == cast(ushort) p, "src");
        }
        else if (cmd == "out")
        {
            expect(n == 2, "out wants hex or none");
            if (tok[1] == "none")
            {
                expect(lastTxLen == 0, "expected no frame");
            }
            else
            {
                ubyte[1514] want;
                size_t wn = parseHex(tok[1], want[]);
                expect(wn > 0, "bad out hex");
                expectFrame("last emitted frame", want[0 .. wn]);
            }
        }
        else if (cmd == "fd")
        {
            expect(n == 2, "fd wants n");
            long v = parseLong(tok[1]);
            expect(v >= 0 && lastSocketFd == cast(int) v, "descriptor");
        }
        else if (cmd == "peer")
        {
            expect(n == 4, "peer wants fd ip port");
            ubyte[4] ip;
            long p = parseLong(tok[3]);
            long fdv = parseLong(tok[1]);
            expect(parseIp(tok[2], ip) && p >= 0 && p <= 65535 && fdv >= 0, "bad peer");
            expect(lastAcceptFd == cast(int) fdv && lastAcceptIp == ip
                    && lastAcceptPort == cast(ushort) p, "accept child");
        }
        else if (cmd == "state")
        {
            expect(n == 3, "state wants fd name");
            TcpState st;
            bool none;
            expect(stateName(tok[2], st, none), "bad state name");
            TcpState got;
            bool open = tbl.stateOf(cast(int) parseLong(tok[1]), got);
            if (none)
                expect(!open, "descriptor should be closed");
            else
                expect(open && got == st, open ? stateText(got) : "descriptor closed");
        }
        else if (cmd == "ready")
        {
            expect(n == 3, "ready wants fd mask");
            long v = parseLong(tok[2]);
            expect(v >= 0 && v <= 7, "bad mask");
            ubyte got = tbl.ready(cast(int) parseLong(tok[1]));
            expect(got == cast(ubyte) v, "readiness mask");
        }
        else if (cmd == "port")
        {
            expect(n == 3, "port wants fd port");
            long v = parseLong(tok[2]);
            expect(v >= 0 && v <= 65535, "bad port");
            expect(tbl.localPortOf(cast(int) parseLong(tok[1])) == cast(ushort) v, "local port");
        }
        else if (cmd == "eof")
        {
            expect(n == 3, "eof wants fd 0|1");
            bool want = tok[2] == "1";
            expect(tbl.atEof(cast(int) parseLong(tok[1])) == want, "eof flag");
        }
        else if (cmd == "open")
        {
            expect(n == 3, "open wants fd 0|1");
            bool want = tok[2] == "1";
            expect(tbl.isOpen(cast(int) parseLong(tok[1])) == want, "descriptor open flag");
        }
        else if (cmd == "softerr")
        {
            expect(n == 3, "softerr wants fd name");
            SocketError e;
            expect(errName(tok[2], e), "bad error name");
            expect(tbl.softError(cast(int) parseLong(tok[1])) == e, "sticky error");
        }
        else if (cmd == "backlog")
        {
            expect(n == 3, "backlog wants fd n");
            long v = parseLong(tok[2]);
            expect(v >= 0 && tbl.backlogWaiting(cast(int) parseLong(tok[1])) == cast(size_t) v,
                    "backlog depth");
        }
        else
        {
            expect(false, "unknown directive");
        }
    }

    private static ulong parseMs(string s) pure @nogc nothrow
    {
        long v = parseLong(s);
        return v < 0 ? 0 : cast(ulong) v;
    }
}

// ---------------------------------------------------------------------------
// Gate
// ---------------------------------------------------------------------------

private void report(size_t idx, size_t checks) @trusted @nogc nothrow
{
    printf("packet-replay: trace %d ok (%d checks)\n", cast(int) idx, cast(int) checks);
}

unittest
{
    static Replay r;
    size_t total = 0;
    foreach (idx, text; PACKET_TRACES)
    {
        r = Replay.init;
        r.run(idx, text);
        report(idx, r.checks);
        total += r.checks;
    }
    () @trusted {
        printf("packet-replay: %d wire traces byte-exact, %d checks\n",
                cast(int) PACKET_TRACES.length, cast(int) total);
    }();
    assert(total > 0);
}
