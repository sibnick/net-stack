/// Checked-arithmetic A/B benchmark (ticket f1a77ce5fa).
///
/// Measures the host cost of the checked arithmetic default against
/// the plain wrapping path. Build the same binary twice and compare:
///
///   make bench-checkedint                    # checked (default)
///   make clean && make CHECKED_INT=off bench-checkedint
///
/// Every loop exercises a hot site family converted under ticket
/// 512f86486d: congestion growth, recovery inflation, BBR pacing and
/// BDP, reassembly insert/compaction, window scaling, transport
/// checksum lengths and window arithmetic.
///
/// This module carries no unittests and is filtered out of the test
/// binary; it owns a main() and runs as its own program.
module netkraft.checkedint_bench;

import core.stdc.stdio : printf;
import core.stdc.time : clock, CLOCKS_PER_SEC;

version (CheckedIntOff)
    enum benchMode = "off";
else
    enum benchMode = "on";
import netkraft.meta.config : CongestionAlgo;
import netkraft.net.tcp.congestion;
import netkraft.net.tcp.options : scaleWindow;
import netkraft.net.tcp.reassembly;
import netkraft.net.tcp.seq : SeqForeign, SeqLocal;
import netkraft.net.tcp.tcb : TcpCb;
import netkraft.net.wire.checksum : tcpChecksum;
import netkraft.util.checked : addExact, subExact, toExact;

@safe @nogc nothrow:

private TcpCb cwndAt(uint cwnd, uint ssthresh)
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

/// NewReno slow-start growth (addSat site). Returns a sink value.
private ulong benchRenoSlowStart(const long iters)
{
    CcState st;
    auto cb = cwndAt(14_600u, 1_073_725_440u);
    ulong sink = 0;
    for (long k = 0; k < iters; ++k)
    {
        onAck(cb, st, CongestionAlgo.newReno, CcAck(1460, 20_000, 18_540, 1460, 10, cast(ulong) k));
        if (cb.snd_cwnd > 60_000u)
            cb.snd_cwnd = 14_600u; // stay in slow start
        sink += cb.snd_cwnd;
    }
    return sink;
}

/// Recovery duplicate-ACK inflation (addSat site).
private ulong benchRecoveryInflation(const long iters)
{
    CcState st;
    st.inRecovery = true;
    auto cb = cwndAt(20_000u, 10_000u);
    ulong sink = 0;
    for (long k = 0; k < iters; ++k)
    {
        onDupAck(cb, st, CongestionAlgo.newReno, 1460u, 20_000u, cast(ulong) k);
        if (cb.snd_cwnd > 8_000_000u)
            cb.snd_cwnd = 20_000u;
        sink += cb.snd_cwnd;
    }
    return sink;
}

/// CUBIC without loss history: slow start (addSat site).
private ulong benchCubicSlowStart(const long iters)
{
    CcState st;
    auto cb = cwndAt(14_600u, 1_073_725_440u);
    ulong sink = 0;
    for (long k = 0; k < iters; ++k)
    {
        onAck(cb, st, CongestionAlgo.cubic, CcAck(1460, 20_000, 18_540, 1460, 10, cast(ulong) k));
        if (cb.snd_cwnd > 60_000u)
            cb.snd_cwnd = 14_600u;
        sink += cb.snd_cwnd;
    }
    return sink;
}

/// BBR pacing schedule (mulExact/addExact/subExact sites).
private ulong benchBbrPacing(const long iters)
{
    Bbr b;
    b.btlBwBps = 1_000_000_000UL;
    ulong sink = 0;
    for (long k = 0; k < iters; ++k)
        sink += b.scheduleNextSend(1460u, cast(ulong) k);
    return sink;
}

/// BBR BDP (toExact site).
private ulong benchBbrBdp(const long iters)
{
    Bbr b;
    b.btlBwBps = 1_000_000_000UL;
    b.rtpropTicks = 10;
    ulong sink = 0;
    for (long k = 0; k < iters; ++k)
    {
        b.rtpropTicks = cast(uint)(8 + k % 5);
        sink += bbrBdp(b);
    }
    return sink;
}

/// Reassembly: buffer a run, gap-fill, deliver, coalesce and compact
/// (addExact/subExact sites plus the pool path).
private ulong benchReassemblyCycle(const long iters)
{
    static immutable ubyte[192] filler = 0xA5;
    ulong sink = 0;
    ubyte[4096] got;
    for (long k = 0; k < iters; ++k)
    {
        ReassemblyBuf r;
        size_t n = 0;
        void snk(const(ubyte)[] d) @safe @nogc nothrow
        {
            got[n .. n + d.length] = d[];
            n += d.length;
        }
        // Buffer [128,192), deliver [0,40), gap-fill [40,128):
        // the fill triggers delivery plus coalesce plus pool reuse.
        if (r.insert(SeqForeign(128u), filler[0 .. 64], REASM_CAPACITY,
                &snk) != ReasmResult.buffered)
            return 1;
        if (r.insert(SeqForeign(0u), filler[0 .. 40], REASM_CAPACITY, &snk) != ReasmResult
                .delivered)
            return 2;
        if (r.insert(SeqForeign(40u), filler[0 .. 88], REASM_CAPACITY,
                &snk) != ReasmResult.delivered)
            return 3;
        sink += n + r.advertise();
    }
    return sink;
}

/// Window scale factor (mulExact site).
private ulong benchScaleWindow(const long iters)
{
    ulong sink = 0;
    for (long k = 0; k < iters; ++k)
        sink += scaleWindow(65_535u, cast(uint)(k % 15));
    return sink;
}

/// Transport checksum over a full-MSS segment (toExact length site
/// plus the SIMD accumulator from ticket 580396e83e).
private ulong benchTransportChecksum(const long iters)
{
    static immutable ubyte[4] srcIp = [10, 0, 2, 15];
    static immutable ubyte[4] dstIp = [10, 0, 2, 2];
    ubyte[1480] seg = 0x5A;
    ulong sink = 0;
    for (long k = 0; k < iters; ++k)
    {
        seg[0] = cast(ubyte) k;
        sink += tcpChecksum(srcIp, dstIp, seg[]);
    }
    return sink;
}

/// Socket window arithmetic (subExact and toExact sites, the shape of
/// the receive-window computation in posix/socket.d).
private ulong benchWindowMath(const long iters)
{
    ulong sink = 0;
    size_t ringLen = 4096;
    for (long k = 0; k < iters; ++k)
    {
        immutable size_t cnt = cast(size_t)(k % 4096);
        immutable uint w = toExact!uint(ringLen > cnt ? subExact(ringLen, cnt) : 0);
        sink += addExact(w, cnt);
    }
    return sink;
}

private struct Bench
{
    string name;
    long iters;
    ulong function(const long) nothrow @nogc fn;
}

@system nothrow:

extern (C) int main() nothrow @system
{
    printf("netkraft checked-arithmetic bench: mode=%s clock_hz=%ld\n",
            benchMode.ptr, cast(long) CLOCKS_PER_SEC);
    Bench[9] benches = [
        Bench("renoSlowStart", 5_000_000, &benchRenoSlowStart),
        Bench("recoveryInflate", 5_000_000, &benchRecoveryInflation),
        Bench("cubicSlowStart", 5_000_000, &benchCubicSlowStart),
        Bench("bbrPacing", 5_000_000, &benchBbrPacing),
        Bench("bbrBdp", 20_000_000, &benchBbrBdp),
        Bench("reassemblyCycle", 100_000, &benchReassemblyCycle),
        Bench("scaleWindow", 20_000_000, &benchScaleWindow),
        Bench("transportCsum", 200_000, &benchTransportChecksum),
        Bench("windowMath", 20_000_000, &benchWindowMath),
    ];
    foreach (b; benches)
    {
        immutable auto t0 = clock();
        immutable ulong sink = b.fn(b.iters);
        immutable auto t1 = clock();
        if (sink == ulong.max)
            printf("sink guard %llu\n", sink); // keep every loop alive
        printf("%-16s iters=%-9ld %10.3f ns/op (sink=%llu)\n", b.name.ptr, b.iters,
                cast(double)(t1 - t0) * 1_000_000_000.0 / cast(
                    double) CLOCKS_PER_SEC / cast(double) b.iters, sink);
    }
    return 0;
}
