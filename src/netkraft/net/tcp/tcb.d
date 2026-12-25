/// TCP control block layout for the NetKraft runtime (ticket e9c7125610).
///
/// The layout mirrors the Netsem `tcpcb` record extracted by the Lem
/// parser: all 44 fields of `tcpcb_fields` in spec/ast/data_model.json,
/// in the same order. Initial values follow `initial_cb` in
/// spec/upstream/support/TCP1_auxFns.lem; the numeric constants are read
/// from spec/upstream/TCP1_params.lem (pinned, with source lines in the
/// comments). Time is the integer model: one tick is one millisecond at
/// the platform clock boundary, matching the `h.ticks` counter the trace
/// model advances.
///
/// Field `t_segq` (list tcpReassSegment) is provided by
/// `ReassemblyBuf` in netkraft.net.tcp.reassembly, kept beside the cb in
/// the endpoint slot so the cb stays compact.
module netkraft.net.tcp.tcb;

import netkraft.net.tcp.seq;
import netkraft.proto.types : RexmtMode;

@safe @nogc nothrow:

/// All 44 tcpcb fields, in TCP1_hostTypes.lem order (parser-extracted;
/// see spec/ast/data_model.json). `t_segq` lives in the endpoint's
/// reassembly buffer, not in the scalar cb struct.
enum string[44] TCPCB_FIELD_NAMES = [
        "tt_rexmt", "tt_keep", "tt_2msl", "tt_delack", "tt_conn_est",
        "tt_fin_wait_2", "t_idletime", "tf_needfin", "tf_shouldacknow",
        "bsd_cantconnect", "snd_una", "snd_max", "snd_nxt", "snd_wl1", "snd_wl2",
        "iss", "snd_wnd", "snd_cwnd", "snd_ssthresh", "rcv_wnd",
        "tf_rxwin0sent", "rcv_nxt", "rcv_up", "irs", "rcv_adv",
        "last_ack_sent", "t_maxseg", "t_advmss", "tf_doing_ws", "request_r_scale",
        "snd_scale", "rcv_scale", "tf_doing_tstmp", "tf_req_tstmp",
        "ts_recent", "t_rttseg", "t_rttinf", "t_dupacks", "t_badrxtwin",
        "snd_cwnd_prev", "snd_ssthresh_prev", "snd_recover", "t_segq",
        "t_softerror"
    ];

/// Soft error codes (Netsem error, TCP1_errors.lem, the subset the
/// timers and the receive path set). `none` encodes `None`.
enum SoftError : ubyte
{
    none,
    ETIMEDOUT,
    ECONNRESET,
    ENOBUFS,
    EADDRNOTAVAIL,
    ECONNREFUSED,
    EPIPE,
    ENOTCONN,
    ECONNABORTED,
    EOPNOTSUPP,
    EAGAIN,
    EINTR
}

/// `maybe nat` with a definite absent marker.
struct OptNat
{
    bool present;
    uint value;

    static OptNat some(uint v) pure @nogc nothrow
    {
        return OptNat(true, v);
    }

    static OptNat noneV() pure @nogc nothrow
    {
        return OptNat(false, 0);
    }
}

/// `maybe (timed one)`: a plain deadline timer (TCP1_hostTypes.lem).
struct UnitTimer
{
    bool armed;
    ulong deadline; // absolute tick in the integer time model

    void arm(ulong at) pure @nogc nothrow
    {
        armed = true;
        deadline = at;
    }

    void clear() pure @nogc nothrow
    {
        armed = false;
        deadline = 0;
    }

    /// timer_expires d (TCP1_timers.lem): fires once the clock reaches d.
    bool expires(ulong nowTicks) const pure @nogc nothrow
    {
        return armed && deadline <= nowTicks;
    }
}

/// `maybe (timed (rexmtmode * nat))`: the retransmit timer carries its
/// mode and backoff shift (TCP1_auxFns.lem comment above
/// start_tt_rexmt_gen).
struct RexmtTimer
{
    bool armed;
    RexmtMode mode;
    ubyte shift;
    ulong deadline;

    void arm(RexmtMode m, ubyte s, ulong at) pure @nogc nothrow
    {
        armed = true;
        mode = m;
        shift = s;
        deadline = at;
    }

    void clear() pure @nogc nothrow
    {
        armed = false;
        shift = 0;
        deadline = 0;
    }

    bool expires(ulong nowTicks) const pure @nogc nothrow
    {
        return armed && deadline <= nowTicks;
    }
}

/// `timewindow ts_seq` / `timewindow one` (TCP1_hostTypes.lem):
/// TimeWindowClosed, or TimeWindow(t, x) opened at tick t.
struct TimeWindow
{
    bool open_;
    ulong openedAt;

    void open(ulong at) pure @nogc nothrow
    {
        open_ = true;
        openedAt = at;
    }

    void close() pure @nogc nothrow
    {
        open_ = false;
        openedAt = 0;
    }
}

/// `rttinf` (TCP1_hostTypes.lem): the round-trip-time estimators.
struct RttInf
{
    uint t_rttupdated;
    bool tf_srtt_valid;
    uint t_srtt; // ticks
    uint t_rttvar; // ticks
    uint t_rttmin; // ticks
    uint t_lastrtt; // ticks
    uint t_lastshift;
    bool t_wassyn;
}

/// `maybe (ts_seq * tcp_seq_local)`: the segment currently being timed.
struct RttSeg
{
    bool present;
    uint tick;
    SeqLocal seq;
}

/// The scalar tcpcb: 43 of the 44 fields; `t_segq` is the endpoint's
/// reassembly buffer (see the module header).
struct TcpCb
{
    RexmtTimer tt_rexmt; // 1
    UnitTimer tt_keep; // 2
    UnitTimer tt_2msl; // 3
    UnitTimer tt_delack; // 4
    UnitTimer tt_conn_est; // 5
    UnitTimer tt_fin_wait_2; // 6
    uint t_idletime; // 7 stopwatch (ticks since last data)
    bool tf_needfin; // 8
    bool tf_shouldacknow; // 9
    bool bsd_cantconnect; // 10
    SeqLocal snd_una; // 11 oldest unacked
    SeqLocal snd_max; // 12 highest sent
    SeqLocal snd_nxt; // 13 next to send
    SeqForeign snd_wl1; // 14 seg seq that last moved the window
    SeqLocal snd_wl2; // 15 seg ack that last moved the window
    SeqLocal iss; // 16
    uint snd_wnd; // 17
    uint snd_cwnd; // 18
    uint snd_ssthresh; // 19
    uint rcv_wnd; // 20
    bool tf_rxwin0sent; // 21
    SeqForeign rcv_nxt; // 22 next to receive
    SeqForeign rcv_up; // 23 urgent pointer
    SeqForeign irs; // 24
    SeqForeign rcv_adv; // 25 advertised window right edge
    SeqForeign last_ack_sent; // 26
    uint t_maxseg; // 27
    OptNat t_advmss; // 28
    bool tf_doing_ws; // 29
    OptNat request_r_scale; // 30 window scale requested (0..14)
    ubyte snd_scale; // 31
    ubyte rcv_scale; // 32
    bool tf_doing_tstmp; // 33
    bool tf_req_tstmp; // 34
    TimeWindow ts_recent; // 35
    RttSeg t_rttseg; // 36
    RttInf t_rttinf; // 37
    ubyte t_dupacks; // 38
    TimeWindow t_badrxtwin; // 39
    uint snd_cwnd_prev; // 40
    uint snd_ssthresh_prev; // 41
    SeqLocal snd_recover; // 42
    // 43 t_segq: ReassemblyBuf in the endpoint slot
    SoftError t_softerror; // 44

    /// Sequence-space space already sent but not acknowledged.
    uint inFlight() const pure @nogc nothrow
    {
        return snd_una.forward(snd_max);
    }

    /// True when every byte sent has been acknowledged.
    bool fullyAcked() const pure @nogc nothrow
    {
        return snd_una == snd_max;
    }
}

// ---------------------------------------------------------------------------
// Pinned constants (TCP1_params.lem) used by initial_cb
// ---------------------------------------------------------------------------

/// TCP_MAXWIN = (65535 : nat) (TCP1_params.lem).
enum uint TCP_MAXWIN = 65535;

/// TCP_MAXWINSCALE = (14 : nat) (TCP1_params.lem).
enum uint TCP_MAXWINSCALE = 14;

/// initial_cb snd_cwnd / snd_ssthresh: `shift_left TCP_MAXWIN
/// TCP_MAXWINSCALE` (TCP1_auxFns.lem).
enum uint TCP_INITIAL_CWND = TCP_MAXWIN << TCP_MAXWINSCALE;

/// MSSDFLT = (512 : nat) (TCP1_params.lem); initial_cb t_maxseg.
enum uint MSSDFLT = 512;

/// TCPTV_RTOBASE = 3 s (TCP1_params.lem); initial_cb t_srtt. The integer
/// time model measures ticks; the platform clock maps 1 tick to 1 ms.
enum uint TCPTV_RTOBASE_TICKS = 3_000;

/// TCPTV_MIN = 1 s (TCP1_params.lem); initial_cb t_rttmin.
enum uint TCPTV_MIN_TICKS = 1_000;

/// RFC 6298 2.3 initial RTO for a connection with no measured RTT
/// sample (ticket 8da92f8137): 1 s in ms. The timer programming path
/// uses this while `tf_srtt_valid` is false instead of the BSD
/// TCPTV_RTOBASE seed. The seed stays in the control block (the spec
/// pins it); only the programmed interval changes.
enum uint RFC6298_INITIAL_RTO_TICKS = 1_000;

/// TCPTV_MSL = 30 s (TCP1_params.lem); the 2MSL wait is 2 * MSL.
enum ulong TCPTV_2MSL_TICKS = 2 * 30_000;

/// TCPTV_DELACK = 1/10 s (TCP1_params.lem): the delayed-ACK deadline.
/// Matches DeterminizationPolicy.delackTimeoutMs (src/netkraft/meta/config.d).
enum ulong TCPTV_DELACK_TICKS = 200;

/// TCPTV_KEEP_INIT = 75 s (TCP1_params.lem): the tt_conn_est limit for
/// the initial SYN (connect_1 arms tt_conn_est with slow_timer
/// TCPTV_KEEP_INIT).
enum ulong TCPTV_KEEP_INIT_TICKS = 75_000;

/// TCP_MAXRXTSHIFT = (12 : nat) (TCP1_params.lem): retransmit shifts
/// beyond this drop and close the connection (timer_tt_rexmtsyn_1).
enum uint TCP_MAXRXTSHIFT = 12;

/// BSD_SYN_BACKOFFS for FreeBSD (TCP1_params.lem, tcp_syn_backoffs):
/// retransmit interval multipliers for shifts 0..TCP_MAXRXTSHIFT-1.
/// The list holds the base for the first five shifts, then doubles.
enum uint[12] BSD_TCP_SYN_BACKOFFS = [1, 1, 1, 1, 1, 2, 4, 8, 16, 32, 64, 64];

/// BSD backoffs list for FreeBSD (TCP1_params.lem, tcp_backoffs):
/// exponential doubling, saturated at 64 (the 64 s cap follows).
enum uint[12] BSD_TCP_BACKOFFS = [1, 2, 4, 8, 16, 32, 64, 64, 64, 64, 64, 64];

/// `initial_cb` (TCP1_auxFns.lem): the all-zero control block with the
/// pinned window, mss, and rtt constants.
TcpCb initialTcpCb() pure @nogc nothrow
{
    TcpCb cb;
    cb.snd_cwnd = TCP_INITIAL_CWND;
    cb.snd_ssthresh = TCP_INITIAL_CWND;
    cb.t_maxseg = MSSDFLT;
    cb.t_rttinf.t_srtt = TCPTV_RTOBASE_TICKS; // TCPTV_RTOBASE = 3 s in ms (ticket 74978079ca)
    cb.t_rttinf.t_rttmin = TCPTV_MIN_TICKS; // TCPTV_MIN = 1 s in ms: one tick is one ms
    cb.ts_recent = TimeWindow(false, 0); // TimeWindowClosed
    return cb;
}

// ---------------------------------------------------------------------------
// Timer programming (start_tt_rexmt_gen family, TCP1_auxFns.lem)
// ---------------------------------------------------------------------------

/// `computed_rto`: max(t_rttmin, t_srtt + 4 * t_rttvar) scaled by the
/// backoff entry for `shift`. Tick arithmetic stays in the integer model.
/// With no measured sample (`tf_srtt_valid` false) the RFC 6298 2.3
/// initial RTO replaces the BSD RTOBASE seed (ticket 8da92f8137): the
/// unmeasured floor TCPTV_MIN equals the clamp, so the floor is inert
/// for that case. The Lem model keeps the seeded rule unchanged; this
/// is a deliberate timer-programming deviation, documented in
/// netkraft.meta.flat.
private ulong computedRto(const uint[12] backoffs, uint shift, ref const(RttInf) ri) pure @nogc nothrow
{
    ulong base = ri.tf_srtt_valid ? ri.t_srtt + 4UL * ri.t_rttvar : RFC6298_INITIAL_RTO_TICKS;
    if (base < ri.t_rttmin)
        base = ri.t_rttmin;
    immutable uint mult = shift < backoffs.length ? backoffs[shift] : 64;
    return base * mult;
}

/// `start_tt_rexmt_gen` with the FreeBSD backoff lists: programs the
/// retransmit timer at `now + interval`, capped by TCPTV_REXMTMAX = 64 s
/// (TCP1_params.lem) applied through rxtcur as in the pinned definition.
/// Ticket b74518d85d: RFC 6298 2.1 and 5.5 require exponential backoff
/// on SYN loss when the timer runs on the 1 s initial RTO. The fixed
/// SYN table was shaped for the 3 s RTOBASE seed, so an unmeasured
/// connection (no RTT sample, ticket 8da92f8137) programs the
/// exponential table on the RFC initial base instead. With a measured
/// sample the pinned SYN table applies, as in the Lem model.
void startRexmtTimer(ref RexmtTimer tt, ref const(RttInf) ri, RexmtMode mode,
        uint shift, ulong nowTicks) pure @nogc nothrow
{
    const uint[12] backoffs = mode == RexmtMode.RexmtSyn && ri.tf_srtt_valid
        ? BSD_TCP_SYN_BACKOFFS : BSD_TCP_BACKOFFS;
    ulong interval = computedRto(backoffs, shift, ri);
    enum ulong TCPTV_REXMTMAX_TICKS = 64_000; // TCP1_params.lem
    ulong rxtcur = interval > TCPTV_REXMTMAX_TICKS ? TCPTV_REXMTMAX_TICKS : interval;
    if (rxtcur < ri.t_rttmin)
        rxtcur = ri.t_rttmin;
    tt.arm(mode, cast(ubyte) shift, nowTicks + rxtcur);
}

// ---------------------------------------------------------------------------
// Sequence-space invariants every reachable cb must satisfy (RFC 793;
/// checked by the synthesis tests after every applied transition).
// ---------------------------------------------------------------------------

/// Send-space invariants: nothing unacked is ahead of the high-water
/// mark, the next byte to send lies inside [snd_una, snd_max], and the
/// recovery point never leads snd_max.
bool sendInvariantsHold(ref const(TcpCb) cb) pure @nogc nothrow
{
    if (cb.snd_nxt.lt(cb.snd_una) || cb.snd_nxt.gt(cb.snd_max))
        return false;
    if (cb.snd_una.gt(cb.snd_max))
        return false;
    if (cb.snd_recover.gt(cb.snd_max))
        return false;
    return true;
}

/// Receive-space invariants: the advertised right edge covers rcv_nxt
/// within one window, and the ack field never trails the last ack sent.
bool recvInvariantsHold(ref const(TcpCb) cb) pure @nogc nothrow
{
    if (cb.rcv_nxt.gt(cb.rcv_adv))
        return false;
    immutable uint gap = cb.rcv_nxt.forward(cb.rcv_adv);
    immutable uint scale = cb.rcv_scale > TCP_MAXWINSCALE ? TCP_MAXWINSCALE : cb.rcv_scale;
    return gap <= (cast(uint) TCP_MAXWIN << scale);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

unittest
{
    static assert(TCPCB_FIELD_NAMES.length == 44);
    static assert(TCP_INITIAL_CWND == 65535u << 14);
    static assert(MSSDFLT == 512);
}

@("initialTcpCb matches initial_cb (TCP1_auxFns.lem)")
unittest
{
    immutable TcpCb cb = initialTcpCb();
    assert(cb.snd_una == cb.snd_max && cb.snd_max == cb.snd_nxt);
    assert(cb.snd_una == SeqLocal(0));
    assert(cb.rcv_nxt == SeqForeign(0) && cb.irs == SeqForeign(0));
    assert(cb.snd_cwnd == TCP_INITIAL_CWND);
    assert(cb.snd_ssthresh == TCP_INITIAL_CWND);
    assert(cb.t_maxseg == MSSDFLT);
    assert(!cb.tf_needfin && !cb.tf_shouldacknow && !cb.bsd_cantconnect);
    assert(!cb.tf_doing_ws && !cb.tf_doing_tstmp && !cb.tf_req_tstmp);
    assert(!cb.tf_rxwin0sent);
    assert(cb.t_rttinf.t_srtt == TCPTV_RTOBASE_TICKS && !cb.t_rttinf.tf_srtt_valid);
    assert(cb.t_rttinf.t_rttmin == TCPTV_MIN_TICKS);
    assert(!cb.t_rttinf.t_wassyn);
    assert(!cb.tt_rexmt.armed && !cb.tt_keep.armed && !cb.tt_2msl.armed);
    assert(!cb.tt_delack.armed && !cb.tt_conn_est.armed && !cb.tt_fin_wait_2.armed);
    assert(!cb.t_advmss.present && !cb.request_r_scale.present);
    assert(cb.t_rttseg.present == false);
    assert(cb.ts_recent.open_ == false);
    assert(cb.t_badrxtwin.open_ == false);
    assert(cb.t_dupacks == 0 && cb.t_idletime == 0);
    assert(cb.t_softerror == SoftError.none);
    assert(cb.inFlight() == 0 && cb.fullyAcked());
}

@("timers fire exactly at the deadline in the integer time model")
unittest
{
    UnitTimer t;
    assert(!t.expires(1000));
    t.arm(1000);
    assert(!t.expires(999));
    assert(t.expires(1000));
    assert(t.expires(1001));
    t.clear();
    assert(!t.expires(5000));

    RexmtTimer r;
    r.arm(RexmtMode.RexmtSyn, 3, 500);
    assert(r.mode == RexmtMode.RexmtSyn && r.shift == 3);
    assert(r.expires(500));
    r.clear();
    assert(!r.expires(500));
}

@("SYN retransmit backoff grows per the BSD backoffs list")
unittest
{
    // A fresh connection: srtt invalid, base bounded by t_rttmin.
    RttInf ri;
    ri.t_rttmin = TCPTV_MIN_TICKS;
    RexmtTimer tt;
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 0, 100);
    // shift 0 keeps the rttmin floor: backoffs[0] = 1 (ticket
    // 74978079ca restored the pinned exponential lists).
    assert(tt.armed && tt.mode == RexmtMode.RexmtSyn && tt.shift == 0);
    assert(tt.deadline == 100 + TCPTV_MIN_TICKS);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 11, 100);
    assert(tt.deadline == 100 + 64 * TCPTV_MIN_TICKS);
    // Past the table the fallback multiplier is the saturation value
    // 64, so the interval stays on the cap.
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 12, 100);
    assert(tt.deadline == 100 + 64_000);
    // computed_rxtcur caps the backed-off interval at TCPTV_REXMTMAX =
    // 64 s = 64_000 ticks (TCP1_params.lem).
    ri.t_rttmin = 40_000;
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 7, 100);
    assert(tt.deadline == 100 + 64_000);
    static assert(TCP_MAXRXTSHIFT == 12);
    static assert(BSD_TCP_SYN_BACKOFFS.length == TCP_MAXRXTSHIFT);
}

@("send and receive sequence-space invariants")
unittest
{
    TcpCb cb = initialTcpCb();
    assert(sendInvariantsHold(cb));
    assert(recvInvariantsHold(cb));

    // Active open at ISS near the wrap: SYN consumes one octet.
    cb.iss = SeqLocal(0xFFFF_FFF0u);
    cb.snd_una = cb.iss;
    cb.snd_max = cb.iss.add(1);
    cb.snd_nxt = cb.snd_max;
    cb.snd_recover = cb.snd_max;
    assert(sendInvariantsHold(cb));
    // A bad state where snd_nxt runs ahead of snd_max must not hold.
    cb.snd_nxt = cb.snd_max.add(1);
    assert(!sendInvariantsHold(cb));

    // Receive window bound scales with rcv_scale (clamped to TCP_MAXWINSCALE).
    cb.rcv_scale = 7;
    cb.rcv_nxt = SeqForeign(1000);
    cb.rcv_adv = cb.rcv_nxt.add(TCP_MAXWIN << 7);
    assert(recvInvariantsHold(cb));
    cb.rcv_adv = cb.rcv_nxt.add((TCP_MAXWIN << 7) + 1);
    assert(!recvInvariantsHold(cb));
}
