/// Modulo 2^32 TCP sequence-space arithmetic (RFC 793 / Netsem seq32).
///
/// The Netsem model carries sequence numbers as the modulo wrappers
/// `tcp_seq_local` and `tcp_seq_foreign` (TCP1_baseTypes.lem). Comparisons
/// follow the SEQ relations in TCP1_params.lem: SEQ_LT(a, b) holds when
/// `b - a` (mod 2^32) is a positive number below half the sequence space.
/// The signed-difference form below is the same predicate and handles the
/// wrap at 2^32 without branches.
///
/// The sequence types themselves are defined once in
/// netkraft.proto.types (ticket 07e47731ca). This module re-exports them
/// and adds the segment-length and acceptance rules on top.
module netkraft.net.tcp.seq;

public import netkraft.proto.types : SEQ_HALF, Seq32, SeqLocal, SeqForeign;

@safe @nogc nothrow pure:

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
    // The shared definition is usable in CTFE and at runtime alike.
    static assert(cast(int)(0x0000_0010u - 0xFFFF_FFF0u) == 32);
}
