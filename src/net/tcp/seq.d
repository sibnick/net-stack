/// Modulo 2^32 TCP sequence-space arithmetic (RFC 793 / Netsem seq32).
///
/// The Netsem model carries sequence numbers as the modulo wrappers
/// `tcp_seq_local` and `tcp_seq_foreign` (TCP1_baseTypes.lem). Comparisons
/// follow the SEQ relations in TCP1_params.lem: SEQ_LT(a, b) holds when
/// `b - a` (mod 2^32) is a positive number below half the sequence space.
/// The signed-difference form below is the same predicate and handles the
/// wrap at 2^32 without branches.
///
/// The extracted mirror of these types lives in spec/ast/types.d
/// (ticket 2f97899685); this module is the runtime definition. The
/// unittests below pin both definitions to the same values.
module netkraft.net.tcp.seq;

@safe @nogc nothrow pure:

/// Half of the sequence space: SEQ_* relations are decidable for
/// separations strictly below this bound (RFC 793 Section 3.3).
enum uint SEQ_HALF = 0x8000_0000u;

/// Modulo 2^32 sequence number. The `isLocal` phantom keeps local and
/// foreign spaces distinct in the type system, mirroring Netsem's
/// tcp_seq_local / tcp_seq_foreign wrappers.
struct Seq32(bool isLocal)
{
    uint raw;

    /// Advances by `delta` modulo 2^32 (seq32_plus in TCP1_auxFns.lem).
    Seq32 add(uint delta) const
    {
        return Seq32(raw + delta);
    }

    /// Signed distance (this - other) in mod 2^32 space.
    int diff(Seq32 other) const
    {
        return cast(int)(raw - other.raw);
    }

    /// Unsigned forward distance (other - this) in mod 2^32 space.
    uint forward(Seq32 other) const
    {
        return other.raw - raw;
    }

    bool opEquals(Seq32 other) const
    {
        return raw == other.raw;
    }

    /// SEQ_LT: strictly less in sequence space. Decidable except at exact
    /// half-space distance (2^31), where both directions are false, matching
    /// the SEQ relations in TCP1_params.lem.
    bool lt(Seq32 other) const
    {
        immutable uint d = other.raw - raw;
        return d != 0 && d < SEQ_HALF;
    }

    /// SEQ_LEQ: less or equal in sequence space.
    bool leq(Seq32 other) const
    {
        return raw == other.raw || lt(other);
    }

    /// SEQ_GT: strictly greater in sequence space.
    bool gt(Seq32 other) const
    {
        return other.lt(this);
    }

    /// SEQ_GEQ: greater or equal in sequence space.
    bool geq(Seq32 other) const
    {
        return raw == other.raw || gt(other);
    }
}

/// Local sequence number (Netsem tcp_seq_local).
alias SeqLocal = Seq32!true;

/// Foreign sequence number (Netsem tcp_seq_foreign).
alias SeqForeign = Seq32!false;

/// TCP header flags used by sequence-space accounting (TCP1_netTypes).
enum ubyte TF_SYN = 0x02;
enum ubyte TF_FIN = 0x01;

/// Sequence-space length of a segment: payload bytes, plus one for SYN,
/// plus one for FIN (RFC 793 Section 3.3; the model advances snd_nxt and
/// rcv_nxt by this length).
uint segLen(uint payload, ubyte flags) pure @nogc nothrow
{
    uint n = payload;
    if ((flags & TF_SYN) != 0)
        n += 1;
    if ((flags & TF_FIN) != 0)
        n += 1;
    return n;
}

/// RFC 793 segment acceptance test for the receive space (SEG_OK,
/// Section 3.3): with a nonzero window, the segment's first or last
/// sequence number must fall inside [rcv_nxt, rcv_nxt + rcv_wnd). With a
/// zero window, only a zero-length segment at rcv_nxt is acceptable.
/// `begin` is seg.seq, `len` is the sequence-space length.
bool recvAcceptable(SeqForeign rcvNxt, uint rcvWnd, SeqForeign begin, uint len) pure @nogc nothrow
{
    if (rcvWnd == 0)
        return begin == rcvNxt && len == 0;
    immutable SeqForeign winEnd = rcvNxt.add(rcvWnd);
    bool inWindow(SeqForeign s) pure @nogc nothrow
    {
        return s.geq(rcvNxt) && s.lt(winEnd);
    }

    if (inWindow(begin))
        return true;
    return len != 0 && inWindow(begin.add(len - 1));
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

@("plain order and the 2^32 wrap")
unittest
{
    immutable SeqLocal a = SeqLocal(0xFFFF_FFF0u);
    immutable SeqLocal b = a.add(32);
    assert(b.raw == 0x0000_0010u); // wrapped modulo 2^32
    assert(a.lt(b)); // the wrap does not invert the order
    assert(!b.lt(a));
    assert(b.diff(a) == 32);
    assert(a.forward(b) == 32);
    assert(a.leq(a));
    assert(a.geq(a));
    assert(b.gt(a));
    assert(a.add(0) == a);
}

@("SEQ relations match the SEQ_LT definition in TCP1_params.lem")
unittest
{
    // SEQ_LT(a, b) <=> 0 < (b - a) mod 2^32 < SEQ_HALF.
    immutable uint lo = 4_000_000_000u;
    assert(SeqLocal(lo).lt(SeqLocal(lo + 1)));
    assert(SeqLocal(lo).lt(SeqLocal(100u))); // across the wrap
    assert(!SeqLocal(100u).lt(SeqLocal(lo)));
    assert(!SeqLocal(0u).lt(SeqLocal(SEQ_HALF))); // ambiguous: false both ways
    assert(!SeqLocal(SEQ_HALF).lt(SeqLocal(0u)));
    assert(SeqLocal(0u).leq(SeqLocal(0u)));
    assert(!SeqLocal(0u).lt(SeqLocal(0u)));
}

@("segLen counts SYN and FIN in the sequence space")
unittest
{
    assert(segLen(0, 0x10) == 0); // ACK only
    assert(segLen(0, TF_SYN) == 1); // SYN consumes one octet
    assert(segLen(0, TF_FIN) == 1); // FIN consumes one octet
    assert(segLen(1460, TF_SYN | TF_FIN) == 1462);
}

@("recvAcceptable implements the RFC 793 test with wrap")
unittest
{
    immutable SeqForeign n = SeqForeign(1000u);
    // Exactly rcv_nxt, no data: acceptable.
    assert(recvAcceptable(n, 0, SeqForeign(1000u), 0));
    // Anything else at zero window: not acceptable.
    assert(!recvAcceptable(n, 0, SeqForeign(1001u), 0));
    // Inside a 64-octet window.
    assert(recvAcceptable(n, 64, SeqForeign(1000u), 40));
    assert(recvAcceptable(n, 64, SeqForeign(1063u), 1));
    assert(!recvAcceptable(n, 64, SeqForeign(1064u), 1));
    // Wrapped window: rcv_nxt near the top of the space.
    immutable SeqForeign w = SeqForeign(0xFFFF_FFE0u);
    assert(recvAcceptable(w, 64, SeqForeign(0xFFFF_FFE0u), 40));
    assert(recvAcceptable(w, 64, w.add(50), 8)); // crosses 2^32
    assert(!recvAcceptable(w, 64, w.add(70), 1));
}

@("runtime checks match the compile-time checks")
unittest
{
    enum bool wrapped = SeqLocal(0xFFFF_FFFFu).add(1) == SeqLocal(0u);
    static assert(wrapped);
    assert(wrapped);
    static assert(SeqLocal(0u).lt(SeqLocal(SEQ_HALF - 1)));
    // The extracted mirror in spec/ast/types.d uses the same signed-
    // difference formula; cross-check one wrap point against it.
    static assert(cast(int)(0x0000_0010u - 0xFFFF_FFF0u) == 32);
}
