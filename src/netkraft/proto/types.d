/// Shared Netsem protocol vocabulary: the single source of definition for
/// protocol types that both the CTFE-generated semantics and the runtime
/// use (ticket 07e47731ca).
///
/// The types were extracted from spec/upstream/ (Lem). Pin:
/// 0b02450eee334fc42f74ad3da09d3ce1a0698a48.
///
/// The Lem parser emits tcpstate indices in exactly the TcpState order
/// below. The gate asserts in netkraft.meta.compiler pin that contract.
/// The shadow control-block, timer, and wire-struct mirrors were removed:
/// the runtime definitions in netkraft.net.tcp.tcb and
/// netkraft.net.wire.headers are now the only source for those layouts.
module netkraft.proto.types;

@safe @nogc nothrow pure:

/// TCP connection states (RFC 793 / Netsem TCP1_preHostTypes.tcpstate).
enum TcpState : ubyte
{
    CLOSED,
    LISTEN,
    SYN_SENT,
    SYN_RECEIVED,
    ESTABLISHED,
    CLOSE_WAIT,
    FIN_WAIT_1,
    CLOSING,
    LAST_ACK,
    FIN_WAIT_2,
    TIME_WAIT
}

/// Half of the sequence space: SEQ_* relations are decidable for
/// separations strictly below this bound (RFC 793 Section 3.3).
enum uint SEQ_HALF = 0x8000_0000u;

/// Modulo 2^32 sequence number (Netsem seq32). The `isLocal` phantom keeps
/// local and foreign spaces distinct in the type system, mirroring
/// Netsem's tcp_seq_local / tcp_seq_foreign wrappers (TCP1_baseTypes.lem).
/// Comparisons follow the SEQ relations in TCP1_params.lem.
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

/// Retransmission timer modes (Netsem TCP1_hostTypes.rexmtmode).
enum RexmtMode : ubyte
{
    RexmtSyn,
    Rexmt,
    Persist
}

/// Netsem timer identifiers mapped from TCP1_hostTypes.tcpcb.
enum TcpTimerKind : ubyte
{
    tt_rexmt,
    tt_2msl,
    tt_delack,
    tt_keep,
    tt_conn_est,
    tt_fin_wait_2
}

unittest
{
    // Verify all 11 RFC 793 states exist in parser order.
    static assert(TcpState.CLOSED == 0);
    static assert(TcpState.TIME_WAIT == 10);
    static assert(TcpState.max + 1 == 11);

    // Verify mod 2^32 wraparound arithmetic and comparison.
    immutable SeqLocal a = SeqLocal(0xFFFF_FFF0u);
    immutable SeqLocal b = a.add(32);
    static assert(b.raw == 0x0000_0010u);
    assert(a.lt(b));
    assert(!b.lt(a));
    assert(b.diff(a) == 32);

    // SEQ_LT(a, b) <=> 0 < (b - a) mod 2^32 < SEQ_HALF (TCP1_params.lem).
    assert(!SeqLocal(0u).lt(SeqLocal(SEQ_HALF))); // ambiguous both ways
    assert(!SeqLocal(SEQ_HALF).lt(SeqLocal(0u)));
    assert(SeqLocal(0u).leq(SeqLocal(0u)));
    assert(SeqLocal(0u).geq(SeqLocal(0u)));
}
