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
