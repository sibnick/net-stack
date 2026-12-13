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

// ---------------------------------------------------------------------------
// Ticket 0e4adcce1a: reassembly compaction ordering
// ---------------------------------------------------------------------------

/// Delivery sink for these tests: counts delivered bytes. A struct
/// method delegate avoids closures, as in netkraft.net.tcp.reassembly.
private struct CountSink
{
    uint n;

    void put(const(ubyte)[] b) pure @nogc nothrow
    {
        n += cast(uint) b.length;
    }
}

@("out-of-order inserts keep working past REASM_CAPACITY cumulative bytes")
unittest
{
    // One round buffers 512 out-of-order bytes and delivers them by
    // filling the gap. Sixteen rounds already move more cumulative
    // bytes than the pool holds; before the fix the insert after
    // 8192 cumulative bytes failed with ReasmResult.capacity because
    // compact() sat behind the capacity check.
    ReassemblyBuf r;
    r.reset(SeqForeign(0));
    CountSink snk;
    ubyte[512] blk;
    blk[] = 9;
    uint at = 1;
    foreach (round; 0 .. 24)
    {
        assert(r.insert(SeqForeign(at), blk[], 2 * REASM_CAPACITY,
                &snk.put) == ReasmResult.buffered, "compaction wedge");
        assert(r.insert(SeqForeign(at - 1), blk[0 .. 1], 2 * REASM_CAPACITY,
                &snk.put) == ReasmResult.delivered);
        at += 513;
    }
    assert(snk.n == 24 * 513);
    assert(r.rcvNxt == SeqForeign(24 * 513));
    assert(!r.hasOutOfOrder());
}

@("compaction reclaims the whole pool for one large out-of-order run")
unittest
{
    // Buffer the full pool out of order, deliver it, then buffer a
    // fresh full-pool run. The delivered run leaves poolUsed at the
    // high-water mark; only compaction makes room again.
    ReassemblyBuf r;
    r.reset(SeqForeign(0));
    CountSink snk;
    ubyte[REASM_CAPACITY] big;
    big[] = 5;
    assert(r.insert(SeqForeign(1), big[], REASM_CAPACITY + 1, &snk.put) == ReasmResult.buffered);
    assert(r.insert(SeqForeign(0), big[0 .. 1], REASM_CAPACITY + 1,
            &snk.put) == ReasmResult.delivered);
    assert(r.buffered() == 0);
    // The pool reads as full until compact() reclaims it.
    assert(r.poolUsed == REASM_CAPACITY && r.poolHoles == REASM_CAPACITY);
    assert(r.insert(SeqForeign(REASM_CAPACITY + 2), big[], 4 * REASM_CAPACITY,
            &snk.put) == ReasmResult.buffered);
    assert(r.buffered() == REASM_CAPACITY);
    assert(r.advertise() == 0);
    // Coalesced delivery keeps the pooled bytes intact.
    CountSink drain;
    assert(r.insert(SeqForeign(REASM_CAPACITY + 1), big[0 .. 1],
            4 * REASM_CAPACITY, &drain.put) == ReasmResult.delivered);
    assert(drain.n == 1 + REASM_CAPACITY);
    assert(!r.hasOutOfOrder());
}
