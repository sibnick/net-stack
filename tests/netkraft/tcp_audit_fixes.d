// Regression tests for the 2026-12-13 TCP core audit tickets, fixed on
// branch fix/audit-tcp-core: RTO backoff tables and RttInf tick scale
// (74978079ca), reassembly compaction (0e4adcce1a), RFC 793 window
// updates and RFC 2018 SACK handling (deffa899f5), congestion-control
// overflow and zero-cwnd guards plus PAWS/options edges (b8c0db3996).
module netkraft.tcp_audit_fixes;

import netkraft.net.tcp.reassembly;
import netkraft.net.tcp.sack : SackScoreboard, sackBlocksAcceptable;
import netkraft.net.tcp.seq : SeqForeign;
import netkraft.net.tcp.options : OutOptions, SackBlock, writeOptions;
import netkraft.net.tcp.tcb : BSD_TCP_BACKOFFS, BSD_TCP_SYN_BACKOFFS, RttInf,
    RexmtTimer, TCPTV_MIN_TICKS, TCPTV_RTOBASE_TICKS, initialTcpCb, startRexmtTimer;
import netkraft.proto.types : RexmtMode;

@safe @nogc nothrow:

// ---------------------------------------------------------------------------
// Ticket 74978079ca: RTO backoff tables and RttInf tick scale
// ---------------------------------------------------------------------------

@("backoff tables are the exponential FreeBSD/Netsem lists")
unittest
{
    // RFC 6298 5.5 requires exponential backoff. The pinned model
    // tables (TCP1_params.lem tcp_syn_backoffs / tcp_backoffs) start
    // at 1, so the first retransmit keeps the base RTO.
    static assert(BSD_TCP_SYN_BACKOFFS == [
        1, 1, 1, 1, 1, 2, 4, 8, 16, 32, 64, 64
    ]);
    static assert(BSD_TCP_BACKOFFS == [
        1, 2, 4, 8, 16, 32, 64, 64, 64, 64, 64, 64
    ]);
}

@("initial RttInf values are milliseconds, matching the timer tick")
unittest
{
    // initialTcpCb must agree with startRexmtTimer's tick unit:
    // 1 tick = 1 ms. TCPTV_RTOBASE = 3 s and TCPTV_MIN = 1 s.
    immutable cb = initialTcpCb();
    assert(cb.t_rttinf.t_srtt == TCPTV_RTOBASE_TICKS);
    assert(cb.t_rttinf.t_srtt == 3_000);
    assert(cb.t_rttinf.t_rttmin == TCPTV_MIN_TICKS);
    assert(cb.t_rttinf.t_rttmin == 1_000);
}

@("first RTO equals the base RTO, not double it")
unittest
{
    // The shim estimator (posix/socket.d shimRttInf): srtt at
    // TCPTV_RTOBASE, rttvar 0, rttmin at TCPTV_MIN. Ticket 8da92f8137
    // needs a keep-alive stall of 3 s at the first retransmit, not 6 s.
    RttInf ri;
    ri.t_srtt = TCPTV_RTOBASE_TICKS;
    ri.t_rttmin = TCPTV_MIN_TICKS;
    RexmtTimer tt;
    startRexmtTimer(tt, ri, RexmtMode.Rexmt, 0, 500);
    assert(tt.deadline == 500 + 3_000);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 0, 500);
    assert(tt.deadline == 500 + 3_000);
}

@("RTO backoff grows exponentially up to the 64 s cap")
unittest
{
    RttInf ri;
    ri.t_srtt = TCPTV_RTOBASE_TICKS;
    ri.t_rttmin = TCPTV_MIN_TICKS;
    RexmtTimer tt;
    // Data shifts 0..11: interval = 3 s * [1,2,4,8,...] capped at
    // TCPTV_REXMTMAX = 64 s.
    enum uint[12] want = [
            3_000, 6_000, 12_000, 24_000, 48_000, 64_000, 64_000, 64_000,
            64_000, 64_000, 64_000, 64_000
        ];
    foreach (shift; 0 .. 12)
    {
        startRexmtTimer(tt, ri, RexmtMode.Rexmt, shift, 0);
        assert(tt.deadline == want[shift]);
    }
    // SYN table: the interval stays at the base for shifts 0..4, then
    // doubles per shift like the pinned tcp_syn_backoffs list.
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 4, 0);
    assert(tt.deadline == 3_000);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 5, 0);
    assert(tt.deadline == 6_000);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 8, 0);
    assert(tt.deadline == 48_000);
    startRexmtTimer(tt, ri, RexmtMode.RexmtSyn, 11, 0);
    assert(tt.deadline == 64_000);
}

