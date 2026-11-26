/// Netsem data model types extracted from spec/upstream/.
/// Pin: 0b02450eee334fc42f74ad3da09d3ce1a0698a48
module spec.ast.types;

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

/// Retransmission timer modes (Netsem TCP1_hostTypes.rexmtmode).
enum RexmtMode : ubyte
{
    RexmtSyn,
    Rexmt,
    Persist
}

/// Modulo 2^32 sequence number wrapper (Netsem seq32).
struct Seq32(bool isLocal)
{
@safe @nogc nothrow pure:
    uint raw;

    /// Returns true if this sequence number is strictly less than other in mod 2^32 space.
    bool opLess(Seq32 other) const
    {
        return cast(int)(raw - other.raw) < 0;
    }

    /// Returns true if this sequence number is less than or equal to other in mod 2^32 space.
    bool leq(Seq32 other) const
    {
        return cast(int)(raw - other.raw) <= 0;
    }

    /// Advances the sequence number by delta modulo 2^32.
    Seq32 add(uint delta) const
    {
        return Seq32(raw + delta);
    }

    /// Returns signed distance (this - other) in mod 2^32 space.
    int diff(Seq32 other) const
    {
        return cast(int)(raw - other.raw);
    }
}

/// Local sequence number (Netsem tcp_seq_local).
alias SeqLocal = Seq32!true;

/// Foreign sequence number (Netsem tcp_seq_foreign).
alias SeqForeign = Seq32!false;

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

/// Timer state for a single Netsem deadline timer.
struct DeadlineTimer
{
    bool active;
    ulong deadlineNs;
}

/// Timer bank for a TCP control block.
struct TcpTimers
{
    DeadlineTimer tt_rexmt;
    RexmtMode rexmtMode;
    ubyte rexmtShift;
    DeadlineTimer tt_2msl;
    DeadlineTimer tt_delack;
    DeadlineTimer tt_keep;
    DeadlineTimer tt_conn_est;
    DeadlineTimer tt_fin_wait_2;
    ulong t_idletimeNs;
}

/// Packed wire representation of Netsem tcpSegment fixed header (20 bytes).
align(1) struct TcpSegmentWire
{
align(1):
    ushort srcPortBE;
    ushort dstPortBE;
    uint seqBE;
    uint ackBE;
    ubyte dataOffsetFlags;
    ubyte flags;
    ushort windowBE;
    ushort checksumBE;
    ushort urgentPtrBE;
}

static assert(TcpSegmentWire.sizeof == 20);

/// Core TCP control block fields mapped from Netsem TCP1_hostTypes.tcpcb.
struct TcpCb
{
    TcpState state;
    TcpTimers timers;
    bool tf_needfin;
    bool tf_shouldacknow;
    bool bsd_cantconnect;
    SeqLocal snd_una;
    SeqLocal snd_max;
    SeqLocal snd_nxt;
    SeqForeign snd_wl1;
    SeqLocal snd_wl2;
    SeqLocal iss;
    uint snd_wnd;
    uint snd_cwnd;
    uint snd_ssthresh;
    uint rcv_wnd;
    bool tf_rxwin0sent;
    SeqForeign rcv_nxt;
    SeqForeign rcv_up;
    SeqForeign irs;
    SeqForeign rcv_adv;
    SeqForeign last_ack_sent;
    uint t_maxseg;
    bool tf_doing_ws;
    ubyte snd_scale;
    ubyte rcv_scale;
    bool tf_doing_tstmp;
    bool tf_req_tstmp;
    uint ts_recent;
    ubyte t_dupacks;
    SeqLocal snd_recover;
}

unittest
{
    // Verify mod 2^32 wraparound comparison
    auto a = SeqLocal(0xFFFF_FFF0u);
    auto b = a.add(32);
    assert(b.raw == 0x0000_0010u);
    assert(a.opLess(b));
    assert(!b.opLess(a));
    assert(b.diff(a) == 32);

    // Verify all 11 RFC 793 states exist
    assert(TcpState.CLOSED == 0);
    assert(TcpState.TIME_WAIT == 10);
}
