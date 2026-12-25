// Regression tests for the core.checkedint site conversion (ticket
// 512f86486d). They pin the boundary behavior of every converted
// family: a site whose raw operation used to wrap now clamps or
// halts, and every in-range site keeps its previous value.
module netkraft.checked_arith_sites;

import netkraft.meta.config : CongestionAlgo;
import netkraft.net.tcp.congestion;
import netkraft.net.tcp.options : scaleWindow;
import netkraft.net.tcp.reassembly;
import netkraft.net.tcp.seq : SeqForeign, SeqLocal;
import netkraft.net.tcp.tcb : TcpCb;

private TcpCb cwndCb(uint cwnd, uint ssthresh) @nogc nothrow
{
    TcpCb cb;
    cb.snd_cwnd = cwnd;
    cb.snd_ssthresh = ssthresh;
    cb.snd_una = SeqLocal(0);
    cb.snd_nxt = SeqLocal(0);
    cb.snd_max = SeqLocal(0);
    cb.snd_recover = SeqLocal(0);
    return cb;
}

@system unittest
{
    // Recovery inflation clamps at the uint bound (RFC 6582 3.4).
    // The raw `cwnd += mss` wrapped to a small window instead.
    CcState st;
    st.inRecovery = true;
    auto cb = cwndCb(uint.max - 100u, 1_000u);
    assert(onDupAck(cb, st, CongestionAlgo.newReno, 1460u, 0u, 0UL) == false);
    assert(cb.snd_cwnd == uint.max);
}

@system unittest
{
    // NewReno slow start clamps at the uint bound.
    CcState st;
    auto cb = cwndCb(uint.max - 10u, uint.max);
    onAck(cb, st, CongestionAlgo.newReno, CcAck(1460, 0, 0, 1460, 10, 2));
    assert(cb.snd_cwnd == uint.max);
}

@system unittest
{
    // CUBIC with no loss history: slow start clamps at the uint bound.
    CcState st;
    auto cb = cwndCb(uint.max - 1u, uint.max);
    onAck(cb, st, CongestionAlgo.cubic, CcAck(1460, 0, 0, 1460, 10, 2));
    assert(cb.snd_cwnd == uint.max);
}

@system unittest
{
    // scaleWindow keeps the shift result and caps the scale value.
    assert(scaleWindow(65535u, 14u) == 65535u << 14);
    assert(scaleWindow(1024u, 7u) == 131_072u);
    assert(scaleWindow(2u, 20u) == 2u << 14);
}

@system unittest
{
    // bbrBdp converts the widened product when it fits a uint.
    Bbr b;
    b.btlBwBps = 100_000_000UL;
    b.rtpropTicks = 50;
    assert(bbrBdp(b) == 5_000_000u);
    Bbr idle;
    assert(bbrBdp(idle) == 0u);
}

@system unittest
{
    // ReassemblyBuf keeps advertise() at capacity minus buffered
    // across an insert, a buffer and a delivery (subExact/addExact
    // conversion keeps every in-range value).
    ReassemblyBuf r;
    ubyte[128] blk;
    foreach (ref x; blk)
        x = 7;
    ubyte[256] got;
    size_t n = 0;
    void snk(const(ubyte)[] d) @safe @nogc nothrow
    {
        got[n .. n + d.length] = d[];
        n += d.length;
    }

    assert(r.insert(SeqForeign(0u), blk[0 .. 40], REASM_CAPACITY, &snk) == ReasmResult.delivered);
    assert(r.advertise() == REASM_CAPACITY);
    assert(r.insert(SeqForeign(128u), blk[0 .. 64], REASM_CAPACITY, &snk) == ReasmResult.buffered);
    assert(r.advertise() == REASM_CAPACITY - 64);
    // The gap fill [40,128) delivers in order, then coalescing
    // empties the buffered run [128,192): the queue drains, so the
    // window is full again.
    assert(r.insert(SeqForeign(40u), blk[0 .. 88], REASM_CAPACITY, &snk) == ReasmResult.delivered);
    assert(r.advertise() == REASM_CAPACITY);
    assert(n == 40 + 88 + 64);
    assert(r.rcvNxt == SeqForeign(192u));
}

// Ticket f01cf298b3

@system unittest
{
    // BBR pacing after a long idle gap saturates the budget
    // accrual instead of halting on mulExact (defect 1).
    TcpCb cb = cwndCb(50_000u, 1_073_725_440u);
    CcState st;
    onAck(cb, st, CongestionAlgo.bbr, CcAck(15_000, 60_000, 45_000, 1500, 40, 1));
    assert(st.bbr.btlBwBps == 375_000); // STARTUP rate: 1_078_125 B/s
    // Two releases leave the idle state: the second lands at
    // tick 2, so pacingStamp is 2 before the gap below.
    assert(st.paceSegment(CongestionAlgo.bbr, 1500, 0) == 0);
    assert(st.paceSegment(CongestionAlgo.bbr, 1500, 0) == 2);
    // A 10^18-tick gap: rate * gap passes ulong.max. The old
    // mulExact halted there. The saturating accrual clamps to the
    // segment need, so the release lands at the call tick.
    enum ulong far = 1_000_000_000_000_000_000UL;
    assert(st.paceSegment(CongestionAlgo.bbr, 1500, far) == far);
    // No banked burst: the next release keeps the paced interval.
    assert(st.paceSegment(CongestionAlgo.bbr, 1500, far) == far + 2);
}

@system unittest
{
    // cubicFriendlyMss clamps at uint.max for huge RTT offsets
    // (defect 2). A long loss-free flow grew past the old fixed-
    // point range.
    enum uint wmax = 4000;
    enum ulong kFp = 14UL * CUBIC_FP; // icbrt(3 * 4000 / 4) == 14
    // In-range sanity: at t == K the estimate is beta * W_max.
    assert(cubicFriendlyMss(wmax, kFp) == wmax * 7 / 10);
    // t - K = 5e12 fixed-point units: the true estimate is about
    // 7.3e9 MSS, past uint.max. The old toExact!uint halted here.
    assert(cubicFriendlyMss(wmax, kFp + 5_000_000_000_000UL) == uint.max);
    // A delta that overflows 3 * delta inside signed long: the
    // old code wrapped to a negative grow and returned the stale
    // beta * W_max estimate.
    assert(cubicFriendlyMss(wmax, kFp + 6_000_000_000_000_000_000UL) == uint.max);
}

@system unittest
{
    // cwndTarget widens the gain product and clamps the uint.max
    // crossing instead of halting (defect 3). Put the BDP just
    // below uint.max.
    TcpCb cb = cwndCb(50_000u, 1_073_725_440u);
    CcState st;
    st.bbr.mode = BbrMode.startup;
    st.bbr.btlBwBps = 20_000_000UL;
    st.bbr.rtpropTicks = 214_000; // BDP = 20 MB/s * 214 s = 4.28 GB
    foreach (ref x; st.bbr.bw)
        x = 20_000_000UL; // keep the max-filter at 20 MB/s
    assert(bbrBdp(st.bbr) == 4_280_000_000u);
    // STARTUP gain 46/16 gives 1.23e10 bytes; the cap 2 * BDP +
    // 10 * MSS gives 8.56e9. Both pass uint.max. The old 32-bit
    // gain product wrapped to a wrong small cwnd.
    onAck(cb, st, CongestionAlgo.bbr, CcAck(1500, 50_000, 48_500, 1500, 214_000, 1));
    assert(st.bbr.mode == BbrMode.startup);
    assert(cb.snd_cwnd == uint.max);
}

@system unittest
{
    // cubicAck at the uint bound: wMss == uint.max with mss == 1.
    // The old addExact(wMss, 1u) halted before the mssCap clamp
    // (defect 4).
    TcpCb cb = cwndCb(uint.max, 1_073_725_440u);
    CcState st;
    st.wmaxMss = 100;
    st.lossTick = 0;
    // elapsed 1000 >= srtt 100: the RTT-boundary branch runs.
    // W_cubic(10 RTTs) = 186 exceeds W_est(10) = 79, so the growth
    // branch adds one MSS to a uint.max window.
    onAck(cb, st, CongestionAlgo.cubic, CcAck(1, uint.max, uint.max - 1, 1, 100, 1000));
    assert(cb.snd_cwnd == uint.max);
}

// Ticket f4a2c975cb

@system unittest
{
    // CUBIC loss response at wmax == uint.max with mss == 1 computes
    // beta * wmax in ulong instead of wrapping wmax * 7 in uint.
    TcpCb cb = cwndCb(uint.max, 1_073_725_440u);
    CcState st;
    assert(!onDupAck(cb, st, CongestionAlgo.cubic, 1u, uint.max, 0UL));
    assert(!onDupAck(cb, st, CongestionAlgo.cubic, 1u, uint.max, 1UL));
    assert(onDupAck(cb, st, CongestionAlgo.cubic, 1u, uint.max, 2UL));
    assert(st.wmaxMss == uint.max);
    // uint.max * 7 / 10 == 3_006_477_106. Old uint math wrapped to 429_496_728.
    assert(cb.snd_ssthresh == 3_006_477_106u);
    assert(cb.snd_cwnd == 3_006_477_106u + 3u); // RFC 6582 3*MSS inflation
}

@system unittest
{
    // CUBIC loss response just above uint.max / 7 does not wrap to
    // tiny values that hit or defeat the 2*MSS floor.
    CcState st1;
    TcpCb cb1 = cwndCb(613_566_757u, 1_073_725_440u);
    onTimeout(cb1, st1, CongestionAlgo.cubic, 1u, 613_566_757u, 10UL);
    assert(cb1.snd_ssthresh == 429_496_729u);
    assert(cb1.snd_cwnd == 1u);

    // 613_566_761 * 7 wrapped mod 2^32 to 31, giving 3 >= 2*MSS.
    CcState st2;
    TcpCb cb2 = cwndCb(613_566_761u, 1_073_725_440u);
    onTimeout(cb2, st2, CongestionAlgo.cubic, 1u, 613_566_761u, 10UL);
    assert(cb2.snd_ssthresh == 429_496_732u);

    // Multi-byte MSS with wmax > uint.max / 7: mss == 4, cwnd == uint.max.
    CcState st3;
    TcpCb cb3 = cwndCb(uint.max, 1_073_725_440u);
    onTimeout(cb3, st3, CongestionAlgo.cubic, 4u, uint.max, 10UL);
    assert(st3.wmaxMss == 1_073_741_823u);
    assert(cb3.snd_ssthresh == 3_006_477_104u);
}

@system unittest
{
    // CUBIC fast convergence (wMss < st.wmaxMss) at a high window
    // computes wMss * 17 / 20 in ulong without wrapping in uint.
    TcpCb cb = cwndCb(3_006_477_106u, 3_006_477_106u);
    CcState st;
    st.wmaxMss = uint.max;
    onTimeout(cb, st, CongestionAlgo.cubic, 1u, 3_006_477_106u, 20UL);
    // 3_006_477_106 * 17 / 20 == 2_555_505_540.
    assert(st.wmaxMss == 2_555_505_540u);
    // RFC 8312 4.6: ssthresh derives from current cwnd (3_006_477_106 * 7 / 10 == 2_104_533_974).
    assert(cb.snd_ssthresh == 2_104_533_974u);
}

@system unittest
{
    // CUBIC loss response keeps the 2*MSS floor for small windows and
    // clamps a 2*MSS floor that exceeds uint.max.
    CcState stSmall;
    TcpCb cbSmall = cwndCb(2000u, 100_000u);
    onTimeout(cbSmall, stSmall, CongestionAlgo.cubic, 1000u, 2000u, 30UL);
    assert(cbSmall.snd_ssthresh == 2000u);
    assert(cbSmall.snd_cwnd == 1000u);

    CcState stBigMss;
    enum uint halfPlusOne = 0x8000_0000u;
    TcpCb cbBigMss = cwndCb(halfPlusOne, uint.max);
    onTimeout(cbBigMss, stBigMss, CongestionAlgo.cubic, halfPlusOne, halfPlusOne, 40UL);
    assert(cbBigMss.snd_ssthresh == uint.max);
    assert(cbBigMss.snd_cwnd == halfPlusOne);
}
