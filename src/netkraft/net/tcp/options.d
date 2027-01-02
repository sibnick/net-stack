/// TCP option codec and RFC 7323 timestamp handling (ticket af835536c0).
///
/// This module implements the option layer of RFC 1323 (window scaling,
/// timestamps) and RFC 2018 (sack-permitted, selective acknowledgment
/// blocks), plus the PAWS accept test of RFC 7323 section 4.2.4.2. The
/// endpoint parses options with it and feeds the model's tcpSegment
/// fields (ws, mss, tcpSegment_ts in TCP1_netTypes.lem) from real bytes.
///
/// Parsing is strict, per the RFCs: an option with a length that does
/// not fit its kind is silently ignored, and a length below two (except
/// EOL and NOP) stops the scan. An option of a kind the stack does not
/// know is skipped and the scan continues (RFC 793 section 3.1). All
/// functions are pure, @nogc, and work on fixed-capacity storage.
module netkraft.net.tcp.options;

import netkraft.net.tcp.seq : SeqForeign;
import netkraft.util.checked : mulExact;

@safe @nogc nothrow pure:

// Option kinds (RFC 793 + IANA TCP parameters registry).
enum ubyte TCPOPT_EOL = 0;
enum ubyte TCPOPT_NOP = 1;
enum ubyte TCPOPT_MSS = 2;
enum ubyte TCPOPT_WS = 3; // window scale, RFC 1323
enum ubyte TCPOPT_SACKOK = 4; // sack-permitted, RFC 2018
enum ubyte TCPOPT_SACK = 5; // sack, RFC 2018
enum ubyte TCPOPT_TS = 8; // timestamp, RFC 1323 / RFC 7323
enum ubyte TCPOPT_TFO = 34; // TCP Fast Open cookie, RFC 7413 section 4.1.1

/// Expected option lengths (RFC 1323 section 4.2.1, RFC 2018 section 3).
enum ubyte TCPWS_LEN = 3;
enum ubyte TCPMSS_LEN = 4;
enum ubyte TCPTS_LEN = 10;

/// TCP_MAXWINSCALE = (14 : nat) (TCP1_params.lem). A received scale
/// above this bound is ignored (RFC 7323 section 2).
enum ubyte TCP_MAXWINSCALE = 14;

/// RFC 2018 section 3: a maximum of four SACK blocks fit one option.
enum uint MAX_SACK_BLOCKS = 4;

/// One received SACK block (RFC 2018): [left edge, right edge).
struct SackBlock
{
    uint left; // foreign sequence space
    uint right; // foreign sequence space
}

/// Strict parse result for one segment's option bytes. A present flag
/// means the option carried a well-formed length and a usable value;
/// a malformed option is dropped with its flag recorded as ignored.
struct RcvOptions
{
    bool hasMss;
    ushort mss;
    bool hasWs;
    ubyte ws;
    bool sackPermitted;
    bool hasTs;
    uint tsval;
    uint tsecr;
    SackBlock[MAX_SACK_BLOCKS] sack;
    ubyte nSack;
    bool wsIgnored; // present but malformed or above 14
    bool tsIgnored; // present but malformed (RFC 7323 4.2.3)
    bool sackIgnored; // present but malformed (RFC 2018 3)

    // RFC 7413 section 4.1.1 Fast Open option, recorded verbatim for
    // the listener arm (ticket 2fea09befc). A cookie of 8 octets or
    // less lands in tfoCookie. A longer cookie records only its
    // length, so verification fails and the SYN completes as a plain
    // handshake. tfoIgnored marks an option whose length is not on
    // the RFC grid (odd, or below 2): the scan ignores the option.
    bool hasTfo; // kind 34 with a legal length (2 to 18, even)
    bool tfoRequest; // Length 2: the peer asks for a cookie
    bool tfoCookieSet; // cookie octets present in the option
    ubyte tfoCookieLen; // cookie octet count on the wire, 1 to 16
    ubyte[8] tfoCookie; // first 8 wire octets of the cookie
    bool tfoIgnored; // kind 34 present with an invalid length

    /// True when the option bytes ended early on malformed data.
    bool stoppedEarly;
}

/// Parses the option area of a received header (RFC 793 section 3.1
/// scan loop with the RFC 1323/2018 strictness rules). Returns false
/// only when the area is inconsistent as a whole (a kind with length
/// below two, except EOL/NOP, also sets `stoppedEarly`).
bool parseOptions(const(ubyte)[] opts, ref RcvOptions rcv) pure @nogc nothrow
{
    rcv = RcvOptions.init;
    size_t i = 0;
    while (i < opts.length)
    {
        immutable ubyte kind = opts[i];
        if (kind == TCPOPT_EOL)
            break;
        if (kind == TCPOPT_NOP)
        {
            i += 1;
            continue;
        }
        if (i + 1 >= opts.length)
        {
            rcv.stoppedEarly = true;
            break;
        }
        immutable ubyte len = opts[i + 1];
        if (len < 2 || i + len > opts.length)
        {
            // A length that does not fit its kind stops the scan
            // (RFC 793: the remaining area is untrustworthy).
            rcv.stoppedEarly = true;
            break;
        }
        const(ubyte)[] o = opts[i .. i + len];
        // RFC 793 section 3.1: an option of a kind the scan does not
        // know is skipped and the scan goes on. A final switch would
        // raise SwitchError on such a kind and halt the process, so the
        // default clause below is required: one unknown option must not
        // stop the stack (ticket 4d56d40edb).
        switch (kind)
        {
        case TCPOPT_EOL:
        case TCPOPT_NOP:
            break; // handled above
        case TCPOPT_MSS:
            if (len == TCPMSS_LEN)
            {
                immutable ushort v = rd16(o[2 .. 4]);
                if (v != 0)
                {
                    rcv.hasMss = true;
                    rcv.mss = v;
                }
            }
            break;
        case TCPOPT_WS:
            if (len == TCPWS_LEN)
            {
                // RFC 7323 2.3: clamp shift counts above 14 to 14.
                rcv.hasWs = true;
                rcv.ws = o[2] > TCP_MAXWINSCALE ? cast(ubyte) TCP_MAXWINSCALE : o[2];
            }
            else
                rcv.wsIgnored = true;
            break;
        case TCPOPT_SACKOK:
            rcv.sackPermitted = len == 2;
            break;
        case TCPOPT_SACK: // RFC 2018: length = 2 + 8 * nblock, nblock at
            // most four; otherwise ignore the option.
            if (len >= 10 && (len - 2) % 8 == 0 && (len - 2) / 8 <= MAX_SACK_BLOCKS)
            {
                foreach (k; 0 .. (len - 2) / 8)
                {
                    rcv.sack[k] = SackBlock(rd32(o[2 + 8 * k .. 6 + 8 * k]),
                            rd32(o[6 + 8 * k .. 10 + 8 * k]));
                }
                rcv.nSack = cast(ubyte)((len - 2) / 8);
            }
            else
                rcv.sackIgnored = true;
            break;
        case TCPOPT_TS: // RFC 7323 4.2.3: ignore a timestamp option whose length
            // is not exactly ten.
            if (len == TCPTS_LEN)
            {
                rcv.hasTs = true;
                rcv.tsval = rd32(o[2 .. 6]);
                rcv.tsecr = rd32(o[6 .. 10]);
            }
            else
                rcv.tsIgnored = true;
            break;
        case TCPOPT_TFO: // RFC 7413 4.1.1 with erratum 4238: Length is even,
            // 2 to 18, and the cookie is 0 or 4 to 16 octets. An option
            // off that grid is ignored. It never stops the scan and
            // never panics the parser (ticket 2fea09befc).
            if (len >= 2 && (len & 1) == 0 && len <= 18)
            {
                immutable ubyte clen = cast(ubyte)(len - 2);
                rcv.hasTfo = true;
                if (clen == 0)
                    rcv.tfoRequest = true;
                else
                {
                    rcv.tfoCookieSet = true;
                    rcv.tfoCookieLen = clen;
                    if (clen <= 8)
                        rcv.tfoCookie[0 .. clen] = o[2 .. len];
                }
            }
            else
                rcv.tfoIgnored = true;
            break;
        default:
            break; // unknown kind: skip len bytes and keep scanning
        }
        i += len;
    }
    return !rcv.stoppedEarly;
}

/// RFC 7323 4.2.4.2 PAWS test. A timestamp older than the stored
/// ts_recent makes the segment unacceptable. The caller keeps ts_recent
/// closed until the first acceptable timestamp arrives; `ageTicks` is
/// the elapsed ticks since the window opened, and the window refreshes
/// once it reaches `ageLimitTicks` (four minutes in model ticks).
/// Returns true when the segment may be processed, and updates
/// `recentSeq` / the window per the RFC when it is acceptable.
bool pawsAccept(ref uint recentSeq, ref bool recentOpen, ref ulong recentOpenedAt, bool hasTs, uint tsval,
        ulong nowTicks, ulong ageLimitTicks, bool tsNegotiated = false, bool seqAllowsUpdate = true) pure @nogc nothrow
{
    if (!hasTs)
        return !tsNegotiated; // RFC 7323 3.2: drop when timestamps negotiated
    immutable bool expired = !recentOpen || ageTicks(elapsed(recentOpenedAt,
            nowTicks)) > ageLimitTicks;
    if (recentOpen && expired)
    {
        // RFC 7323 4.2.4.2 case 3: the window is too old; accept the
        // segment and re-open the window on any value.
        recentSeq = tsval;
        recentOpenedAt = nowTicks;
        return true;
    }
    if (recentOpen && SeqForeign(tsval).lt(SeqForeign(recentSeq)))
        return false; // older timestamp than ts_recent: drop
    if (!recentOpen)
    {
        // First timestamp: open the window.
        recentSeq = tsval;
        recentOpen = true;
        recentOpenedAt = nowTicks;
    }
    else if (seqAllowsUpdate && !SeqForeign(tsval).lt(SeqForeign(recentSeq)))
    {
        // Equal or younger inside the window when SEG.SEQ allows
        // update (RFC 7323 4.3): advance ts_recent and refresh age.
        recentSeq = tsval;
        recentOpenedAt = nowTicks;
    }
    return true;
}

/// Elapsed ticks helper kept separate so the wrap case is explicit:
/// monotonic ticks never wrap in this stack (64-bit counter).
private ulong elapsed(ulong from, ulong now) pure @nogc nothrow
{
    return now > from ? now - from : 0;
}

/// RFC 7323 4.2.4.2 "recent" refresh gate: a window older than the
/// limit (4 MSL / 4 minutes) forces ts_recent to the new value.
ulong ageTicks(ulong elapsedTicks) pure @nogc nothrow
{
    return elapsedTicks;
}

/// Encodes options for one outgoing segment into `buf`, padded with NOP
/// to a four-byte boundary. Fields with no present flag are omitted.
/// When the buffer cannot hold the full set, lower-priority content is
/// dropped first, keeping the timestamp pair (RFC 7323 4.4.1: TS is
/// never dropped except for the SYN-ACK exchange of a non-TS peer).
/// Returns the encoded length, or 0 when `buf` is too small even for
/// the mandatory content.
struct OutOptions
{
    bool withMss;
    ushort mss;
    bool withWs;
    ubyte ws;
    bool withSackOK;
    bool withTs;
    uint tsval;
    uint tsecr;
    const(SackBlock)[] sack; // up to MAX_SACK_BLOCKS
}

uint writeOptions(const OutOptions o, ref ubyte[] buf) pure @nogc nothrow
{
    uint n = 0;
    // Priority: TS, SACK, WS, MSS, SACKOK. Each block is 4-byte
    // aligned, so order does not change alignment.
    if (o.withTs)
    {
        if (buf.length < n + TCPTS_LEN)
            return 0; // TS is mandatory when negotiated
        buf[n] = TCPOPT_TS;
        buf[n + 1] = TCPTS_LEN;
        put32(buf[n + 2 .. n + 6], o.tsval);
        put32(buf[n + 6 .. n + 10], o.tsecr);
        n += TCPTS_LEN;
    }
    // SACK blocks: keep as many whole blocks as fit, NOP-padded to a
    // word boundary (RFC 2018 drops the tail when space is short).
    uint cnt = o.sack.length > MAX_SACK_BLOCKS ? MAX_SACK_BLOCKS : cast(uint) o.sack.length;
    while (cnt > 0)
    {
        immutable uint body = 2 + 8 * cnt;
        immutable uint padded = (body + 3) & ~3U;
        if (buf.length >= n + padded)
        {
            buf[n] = TCPOPT_SACK;
            buf[n + 1] = cast(ubyte)
            body;
            foreach (k; 0 .. cnt)
            {
                put32(buf[n + 2 + 8 * k .. n + 6 + 8 * k], o.sack[k].left);
                put32(buf[n + 6 + 8 * k .. n + 10 + 8 * k], o.sack[k].right);
            }
            foreach (k; body .. padded)
                buf[n + k] = TCPOPT_NOP;
            n += padded;
            break;
        }
        cnt -= 1;
    }

    if (o.withWs && buf.length >= n + 4)
    {
        buf[n] = TCPOPT_WS;
        buf[n + 1] = TCPWS_LEN;
        buf[n + 2] = o.ws;
        buf[n + 3] = TCPOPT_NOP; // WS is three bytes: NOP pad
        n += 4;
    }
    if (o.withMss && buf.length >= n + 4)
    {
        buf[n] = TCPOPT_MSS;
        buf[n + 1] = TCPMSS_LEN;
        put16(buf[n + 2 .. n + 4], o.mss);
        n += 4;
    }
    if (o.withSackOK && buf.length >= n + 2)
    {
        buf[n] = TCPOPT_SACKOK;
        buf[n + 1] = 2;
        n += 2;
        if ((n & 3) != 0)
        {
            if (buf.length < n + (4 - (n & 3)))
            {
                n -= 2;
            }
            else
                while ((n & 3) != 0)
                    buf[n++] = TCPOPT_NOP;
        }
    }
    // Tail pad to a word boundary (ticket b8c0db3996): the timestamp
    // set is ten bytes, and RFC 793 3.1 keeps the option area a whole
    // number of 32-bit words. A buffer too small keeps what fits.
    while ((n & 3) != 0 && buf.length > n)
        buf[n++] = TCPOPT_NOP;
    return n;
}

/// Applies one window-scale factor to a header window (RFC 1323
/// section 2). The product is capped at TCP_MAXWIN << TCP_MAXWINSCALE
/// (1073676288), which fits a uint. A caller that hands in a
/// pre-scaled window would cross the uint bound; mulExact halts there
/// instead of wrapping (ticket 512f86486d).
uint scaleWindow(ushort hdrWindow, uint scale) pure @nogc nothrow
{
    immutable uint s = scale > TCP_MAXWINSCALE ? TCP_MAXWINSCALE : scale;
    return mulExact(cast(uint) hdrWindow, 1u << s);
}

private ushort rd16(const(ubyte)[] b) pure @nogc nothrow
{
    return cast(ushort)((cast(ushort) b[0] << 8) | b[1]);
}

private uint rd32(const(ubyte)[] b) pure @nogc nothrow
{
    return (cast(uint) b[0] << 24) | (cast(uint) b[1] << 16) | (cast(uint) b[2] << 8) | cast(
            uint) b[3];
}

private void put16(ubyte[] d, ushort v) pure @nogc nothrow
{
    d[0] = cast(ubyte)(v >> 8);
    d[1] = cast(ubyte) v;
}

private void put32(ubyte[] d, uint v) pure @nogc nothrow
{
    d[0] = cast(ubyte)(v >> 24);
    d[1] = cast(ubyte)(v >> 16);
    d[2] = cast(ubyte)(v >> 8);
    d[3] = cast(ubyte) v;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

@("parseOptions reads MSS, window scale, sack-permitted, and timestamps")
unittest
{
    // MSS 1460, WS 7, SACK permitted, TS 111/222.
    immutable ubyte[22] o = [
        2, 4, 5, 180, // MSS 1460
        3, 3, 7, 1, // WS 7 + NOP
        4, 2, 1, 1, // SACK permitted + NOP NOP
        8, 10, 0, 0, 0, 111, 0, 0, 0,
        222 // TS
    ];
    RcvOptions r;
    assert(parseOptions(o[], r));
    assert(r.hasMss && r.mss == 1460);
    assert(r.hasWs && r.ws == 7 && !r.wsIgnored);
    assert(r.sackPermitted);
    assert(r.hasTs && r.tsval == 111 && r.tsecr == 222);
    assert(r.nSack == 0 && !r.stoppedEarly);
}

@("parseOptions ignores malformed options per RFC 1323/2018/7323")
unittest
{
    // WS with length 4 (RFC 7323 2: ignore), TS with length 8 (RFC 7323
    // 4.2.3: ignore), SACK with length 7 (RFC 2018: ignore).
    immutable ubyte[20] o = [
        3, 4, 7, 0, // bad WS length
        8, 8, 1, 2, 3, 4, 5, 6, // bad TS length
        5, 7, 0, 0, 0, 0, 0,
        1 // bad SACK length (7 is not 2 + 4 n)
    ];
    RcvOptions r;
    assert(parseOptions(o[], r));
    assert(!r.hasWs && r.wsIgnored);
    assert(!r.hasTs && r.tsIgnored);
    assert(r.nSack == 0 && r.sackIgnored);

    // RFC 7323 2.3: WS value above 14 clamps to 14.
    immutable ubyte[4] wsClamp = [3, 3, 15, 1];
    RcvOptions rc;
    assert(parseOptions(wsClamp[], rc));
    assert(rc.hasWs && rc.ws == TCP_MAXWINSCALE && !rc.wsIgnored);
}

@("parseOptions skips unknown option kinds per RFC 793 3.1")
unittest
{
    // Kind 25 length 8, then MSS 1460, then EOL. The scan skips the
    // unknown option and still reads the option behind it. Before the
    // fix this raised SwitchError and halted the process, which the
    // tcpreq option probes hit (ticket 4d56d40edb).
    immutable ubyte[16] o = [
        25, 8, 1, 2, 3, 4, 5, 6, // unknown kind 25
        2, 4, 5, 180, // MSS 1460
        0, 0, 0,
        0 // EOL and padding
    ];
    RcvOptions r;
    assert(parseOptions(o[], r));
    assert(r.hasMss && r.mss == 1460);
    assert(!r.hasTs && !r.hasWs && !r.stoppedEarly);
    // A kind above every known value also parses cleanly: the switch had
    // no clause for that range.
    immutable ubyte[4] hi = [253, 4, 9, 9];
    RcvOptions h;
    assert(parseOptions(hi[], h));
    assert(!h.hasMss && !h.stoppedEarly);
}

@("parseOptions reads four SACK blocks and stops at a broken length")
unittest
{
    // One block [1000,2000): the declared length of 10 ends the
    // option; the trailing bytes scan as EOL.
    immutable ubyte[16] o = [
        5, 10, 0, 0, 3, 232, 0, 0, 7, 208, 0, 0, 11, 120, 0, 0
    ];
    RcvOptions r;
    assert(parseOptions(o[0 .. 16], r));
    assert(r.nSack == 1);
    assert(r.sack[0].left == 1000 && r.sack[0].right == 2000);
    // Four blocks fill the RFC 2018 option limit (34 bytes).
    ubyte[34] four;
    four[0] = 5;
    four[1] = 34;
    foreach (k; 0 .. 4)
    {
        four[2 + 8 * k] = 0;
        four[3 + 8 * k] = 0;
        four[4 + 8 * k] = 0;
        four[5 + 8 * k] = cast(ubyte)(10 * (k + 1));
        four[6 + 8 * k] = 0;
        four[7 + 8 * k] = 0;
        four[8 + 8 * k] = 0;
        four[9 + 8 * k] = cast(ubyte)(20 * (k + 1));
    }
    RcvOptions f;
    assert(parseOptions(four[], f));
    assert(f.nSack == 4 && f.sack[3].left == 40 && f.sack[3].right == 80);
    // EOL/NOP handling and a kind-2 option with length 1 stops the scan.
    immutable ubyte[6] bad = [1, 2, 1, 4, 5, 204];
    RcvOptions b;
    assert(!parseOptions(bad[], b));
    assert(b.stoppedEarly && !b.hasMss);
}

@("writeOptions round-trips through parseOptions")
unittest
{
    SackBlock[2] blocks = [SackBlock(1000, 2000), SackBlock(3000, 3500)];
    OutOptions o;
    o.withTs = true;
    o.tsval = 42;
    o.tsecr = 7;
    o.sack = blocks[];
    o.withWs = true;
    o.ws = 4;
    o.withMss = true;
    o.mss = 1460;
    o.withSackOK = true;
    ubyte[40] buf;
    auto view = buf[];
    immutable n = writeOptions(o, view);
    assert(n == 40); // TS 10 + SACK 18 + NOP 2 + WS 4 + MSS 4 + SACKOK 2
    RcvOptions r;
    assert(parseOptions(buf[0 .. n], r));
    assert(r.hasTs && r.tsval == 42 && r.tsecr == 7);
    assert(r.nSack == 2 && r.sack[1].left == 3000 && r.sack[1].right == 3500);
    assert(r.hasWs && r.ws == 4);
    assert(r.hasMss && r.mss == 1460);
    assert(!r.stoppedEarly);
}

@("writeOptions keeps the timestamp when space runs rcv")
unittest
{
    SackBlock[2] blocks = [SackBlock(1000, 2000), SackBlock(3000, 3500)];
    OutOptions o;
    o.withTs = true;
    o.tsval = 1;
    o.sack = blocks[];
    o.withWs = true;
    o.ws = 4;
    ubyte[16] buf;
    auto view = buf[];
    immutable n = writeOptions(o, view);
    // TS 10 + WS 4 = 14, padded with 2 NOP to a word (ticket b8c0db3996):
    // an 8-byte SACK block (10 with header) does not fit.
    assert(n == 16);
    RcvOptions r;
    assert(parseOptions(buf[0 .. n], r));
    assert(r.hasTs && r.tsval == 1);
    assert(r.nSack == 0);
    assert(r.hasWs && r.ws == 4);
}

@("PAWS drops a stale timestamp and refreshes ts_recent")
unittest
{
    uint recent = 0;
    bool open_ = false;
    ulong opened = 0;
    enum ulong fourMin = 240_000; // ticks (1 ms per model tick)
    // First timestamp opens the window.
    assert(pawsAccept(recent, open_, opened, true, 1000, 0, fourMin));
    assert(open_ && recent == 1000);
    // A younger timestamp is accepted and updates inside the window.
    assert(pawsAccept(recent, open_, opened, true, 1500, 10, fourMin));
    assert(recent == 1500);
    // An older timestamp is dropped (RFC 7323 4.2.4.2 case 2).
    assert(!pawsAccept(recent, open_, opened, true, 1400, 20, fourMin));
    // A segment without a timestamp is always accepted.
    assert(pawsAccept(recent, open_, opened, false, 0, 30, fourMin));
    // Wrap-safe: just before the wrap, 0xFFFFFFFF then 1 is younger.
    recent = 0xFFFF_FFF0u;
    assert(pawsAccept(recent, open_, opened, true, 0xFFFF_FFFFu, 40, fourMin));
    assert(pawsAccept(recent, open_, opened, true, 1, 50, fourMin));
    assert(recent == 1);
    // Window older than the limit refreshes to the new value.
    opened = 0;
    recent = 5000;
    assert(pawsAccept(recent, open_, opened, true, 4000, fourMin + 1, fourMin));
    assert(recent == 4000);
    // RFC 7323 3.2: timestamp-less segment rejected when negotiated.
    assert(!pawsAccept(recent, open_, opened, false, 0, fourMin + 2, fourMin, true));
    // RFC 7323 4.3: out-of-order segment passes PAWS without updating ts_recent.
    assert(pawsAccept(recent, open_, opened, true, 4500, fourMin + 3, fourMin, true, false));
    assert(recent == 4000);
}

@("scaleWindow applies RFC 1323 shifts with the scale cap")
unittest
{
    assert(scaleWindow(65_535, 0) == 65_535);
    assert(scaleWindow(65_535, 7) == 65_535u << 7);
    assert(scaleWindow(1000, 14) == 1000u << 14);
    assert(scaleWindow(65_535, 14) == 65_535u << 14); // 1073676288 fits
    assert(scaleWindow(1, 15) == 1u << 14); // capped at TCP_MAXWINSCALE
}

@("parseOptions records the RFC 7413 Fast Open option and ignores bad shapes")
unittest
{
    // Ticket 2fea09befc: kind 34 never stops the scan and never
    // panics the parser. Only lengths on the RFC grid (even, 2 to 18)
    // carry meaning. Everything else records tfoIgnored.
    RcvOptions rcv;

    // A cookie request: Length 2, no value.
    immutable ubyte[2] req = [34, 2];
    assert(parseOptions(req[], rcv));
    assert(rcv.hasTfo && rcv.tfoRequest && !rcv.tfoCookieSet && !rcv.tfoIgnored);

    // A full 8-byte cookie records the octets verbatim.
    immutable ubyte[10] full = [34, 10, 1, 2, 3, 4, 5, 6, 7, 8];
    assert(parseOptions(full[], rcv));
    assert(rcv.hasTfo && !rcv.tfoRequest && rcv.tfoCookieSet);
    assert(rcv.tfoCookieLen == 8);
    assert(rcv.tfoCookie[0 .. 8] == [1, 2, 3, 4, 5, 6, 7, 8]);

    // A 32-bit-truncated cookie keeps its 4 octets (RFC 7413 4.1.1).
    immutable ubyte[6] trunc = [34, 6, 9, 8, 7, 6];
    assert(parseOptions(trunc[], rcv));
    assert(rcv.tfoCookieSet && rcv.tfoCookieLen == 4);
    assert(rcv.tfoCookie[0 .. 4] == [9, 8, 7, 6]);

    // Off-grid lengths: odd, or over 18. The option is ignored and the
    // scan continues to the next option.
    immutable ubyte[8] oddLen = [34, 5, 1, 2, 3, 0, 1, 1];
    assert(parseOptions(oddLen[], rcv)); // odd length
    assert(!rcv.hasTfo && rcv.tfoIgnored);
    immutable ubyte[20] big = [
        34, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18
    ];
    assert(parseOptions(big[], rcv)); // Length 20 is off the grid
    assert(!rcv.hasTfo && rcv.tfoIgnored);
    // Even lengths on the grid but off the 32-bit cookie grid (6 and 7
    // cookie octets) still record their length. Verification rejects.
    immutable ubyte[8] mid = [34, 8, 1, 2, 3, 4, 5, 6];
    assert(parseOptions(mid[], rcv));
    assert(rcv.tfoCookieSet && rcv.tfoCookieLen == 6);
    // A 16-octet cookie is legal on the wire but not ours: the parse
    // records the length and the cookie stays unusable.
    immutable ubyte[18] max16 = [
        34, 18, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
    ];
    assert(parseOptions(max16[], rcv));
    assert(rcv.tfoCookieSet && rcv.tfoCookieLen == 16 && !rcv.tfoIgnored);

    // Misplaced kinds: after MSS and window scale, before NOPs, and as
    // the final option. The scan keeps its RFC 793 shape either way.
    immutable ubyte[17] mixed = [
        2, 4, 5, 144, 3, 3, 7, 34, 10, 1, 1, 1, 1, 1, 1, 1, 1
    ];
    assert(parseOptions(mixed[], rcv));
    assert(rcv.hasMss && rcv.hasWs && rcv.tfoCookieSet && rcv.tfoCookieLen == 8);
    assert(!rcv.stoppedEarly);

    // A kind 34 whose length claims bytes past the option area stops
    // the scan exactly like every other kind (RFC 793 3.1): the area
    // is untrustworthy from there on, and no panic follows.
    immutable ubyte[6] spill = [34, 10, 1, 2, 3, 4];
    assert(!parseOptions(spill[], rcv) || rcv.stoppedEarly);
    assert(!rcv.tfoCookieSet);

    // Two requests in one option area: the second overwrites. Nothing
    // else in the header changes.
    immutable ubyte[4] twoReq = [34, 2, 34, 2];
    assert(parseOptions(twoReq[], rcv));
    assert(rcv.hasTfo && rcv.tfoRequest);

    // A kind 34 alone in a non-SYN segment parses the same way: the
    // parser records, and only the listener arm acts on it.
    immutable ubyte[10] lone = [34, 10, 5, 5, 5, 5, 5, 5, 5, 5];
    assert(parseOptions(lone[], rcv));
    assert(rcv.tfoCookieLen == 8);
}
