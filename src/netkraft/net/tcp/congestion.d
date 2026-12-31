/// Pluggable congestion control: NewReno, CUBIC, and BBRv1 (ticket
/// af835536c0).
///
/// The algorithms operate on the TcpCb window fields (snd_cwnd,
/// snd_ssthresh, snd_recover, t_dupacks) and one CcState per socket.
/// The endpoint calls onDupAck / onAck / onTimeout after its own
/// acknowledgment bookkeeping; onDupAck reports when the third
/// duplicate ACK (reno_dupseg = 3, TCP1_params.lem TCP_FAST_RETRANS...
/// see also RFC 5681 section 3.2) asks the caller to retransmit
/// snd_una (fast retransmit).
///
/// References implemented:
///   * RFC 5681 sections 3.1 (slow start, congestion avoidance) and
///     3.2 (fast retransmit);
///   * RFC 6582 (NewReno recovery, including the Appendix A worked
///     example encoded in the unittests);
///   * RFC 8312 (CUBIC with beta = 0.7 and C = 0.4; with these values
///     (1 - beta) / C = 3 / 4 exactly, so K = cbrt(3 * Wmax / 4) in
///     MSS units);
///   * the BBRv1 control law (ACM Queue 2017): STARTUP gain 2.89,
///     DRAIN gain 0.75, the eight-phase ProbeBW gain cycle, ProbeRTT,
///     and a sliding max-filter for BtlBw.
///
/// Documented simplifications, stated so callers know the scope:
///   * time advances in whole model ticks (1 ms each);
///   * CUBIC recomputes its target at RTT boundaries, not per ACK;
///   * BBR rate samples arrive per acknowledgement and the BtlBw
///     window holds the last ten samples (BBRv1 filters per
///     transmission round);
///   * BBR pacing (ticket 76650adc30) schedules releases on whole
///     1 ms ticks, matching plat.unikraft.clock. The release budget
///     accrues at the pacing rate in milli-byte units, so release
///     ticks follow pacing_gain * BtlBw exactly over time; a sender
///     banks at most one segment of credit while idle.
module netkraft.net.tcp.congestion;

import netkraft.meta.config : CongestionAlgo;
import netkraft.net.tcp.seq : SeqLocal;
import netkraft.net.tcp.tcb : TcpCb;
import netkraft.util.checked : addExact, addSat, mulExact, mulSat, subExact, subSat, toExact;

@safe @nogc nothrow pure:

/// Reno's duplicate-ACK threshold (reno_dupseg = 3 in TCP1_params.lem;
/// RFC 5681 section 3.2).
enum ubyte RENO_DUPSEG = 3;

/// One acknowledgement observed by the endpoint.
struct CcAck
{
    uint ackedBytes; // bytes newly acknowledged by this ACK
    uint priorFlight; // bytes in flight before the ACK
    uint inFlight; // bytes in flight after the ACK
    uint mss; // effective MSS
    uint srttTicks; // smoothed RTT (>= 1)
    ulong nowTicks; // model clock
}

/// Per-socket congestion state beside the TcpCb.
struct CcState
{
    bool inRecovery; // RFC 6582 recovery epoch active
    // CUBIC: RFC 8312 state, MSS units.
    uint wmaxMss; // W_max at the last loss
    ulong lossTick; // window start for W_cubic(t)
    // BBR: full mode machine.
    Bbr bbr;

    /// Reset to an idle sender (new connection).
    void reset() pure @nogc nothrow
    {
        inRecovery = false;
        wmaxMss = 0;
        lossTick = 0;
        bbr = Bbr.init;
    }

    // -- microsecond pacing schedule (ticket cc2574661e) -------------
    // Parallel microsecond-resolution schedule for Linux host BBR so
    // high-BDP flows pace at sub-millisecond spacing instead of 1 ms
    // ticks. The 1 ms API above stays unchanged for Unikraft and
    // byte-exact packet-replay compatibility.

    /// Earliest microsecond timestamp for the next paced release; 0 when open.
    ulong pacingNextSendUs(const CongestionAlgo algo) const pure @nogc nothrow
    {
        return algo == CongestionAlgo.bbr ? bbr.pacingNextUs : 0;
    }

    /// True when nowUs has reached the microsecond pacing schedule.
    bool pacingAllowsUs(const CongestionAlgo algo, const ulong nowUs) const pure @nogc nothrow
    {
        return algo != CongestionAlgo.bbr || nowUs >= bbr.pacingNextUs;
    }

    /// Books one bytes-sized release into the microsecond pacing schedule.
    ulong paceSegmentUs(const CongestionAlgo algo, const uint bytes, const ulong nowUs) pure @nogc nothrow
    {
        if (algo != CongestionAlgo.bbr)
            return nowUs;
        return bbr.scheduleNextSendUs(bytes, nowUs);
    }

    // -- pacing schedule (ticket 76650adc30) -------------------------
    // The helpers let TcpEndpoint and SocketTable delay burst sends
    // until the platform clock (plat.unikraft.clock, 1 tick = 1 ms)
    // reaches the next release tick. NewReno and CUBIC are not paced:
    // their helpers report no schedule and allow every release.

    /// Pacing rate in bytes/sec for `algo` (pacing_gain * BtlBw for
    /// BBR). Zero means the controller has no pacing model yet.
    ulong pacingRateBps(const CongestionAlgo algo) const pure @nogc nothrow
    {
        return algo == CongestionAlgo.bbr ? bbrPacingRate(bbr) : 0;
    }

    /// Earliest model tick at which the next paced release may go; 0
    /// when the schedule is open. Compare against the caller's clock.
    ulong pacingNextSendTick(const CongestionAlgo algo) const pure @nogc nothrow
    {
        return algo == CongestionAlgo.bbr ? bbr.pacingNextTick : 0;
    }

    /// True when the clock has reached the schedule, so the caller
    /// may release one segment now. Hold burst sends while false.
    bool pacingAllows(const CongestionAlgo algo, const ulong nowTicks) const pure @nogc nothrow
    {
        return algo != CongestionAlgo.bbr || nowTicks >= bbr.pacingNextTick;
    }

    /// Book one `bytes`-sized release into the pacing schedule at
    /// model tick `nowTicks` (1 tick = 1 ms). Returns the earliest
    /// tick the release is allowed: `nowTicks` when the schedule is
    /// open, else a future tick. After the call the next release
    /// cannot precede the returned tick.
    ulong paceSegment(const CongestionAlgo algo, const uint bytes, const ulong nowTicks) pure @nogc nothrow
    {
        if (algo != CongestionAlgo.bbr)
            return nowTicks;
        return bbr.scheduleNextSend(bytes, nowTicks);
    }
}

// ---------------------------------------------------------------------------
// RFC 5681 / RFC 6582 shared path
// ---------------------------------------------------------------------------

/// Record one duplicate ACK. Returns true exactly on the third
/// duplicate (reno_dupseg), when the caller must retransmit snd_una
/// and enter recovery. ssthresh/cwnd at that point follow the
/// algorithm's loss response; RFC 6582 adds 3*MSS of "inflated" cwnd
/// for NewReno.
bool onDupAck(ref TcpCb cb, ref CcState st, const CongestionAlgo algo, const uint mss,
        const uint priorFlight, const ulong nowTicks) pure @nogc nothrow
{
    if (st.inRecovery)
    {
        // RFC 6582 section 3.4: each further duplicate ACK inflates
        // cwnd by one segment so the sender can probe the path.
        cb.snd_cwnd = addSat(cb.snd_cwnd, mss);
        return false;
    }
    if (cb.t_dupacks < ubyte.max)
        cb.t_dupacks += 1;
    if (cb.t_dupacks < RENO_DUPSEG)
        return false;
    // Fast retransmit point (RFC 5681 3.2): halve the window.
    st.inRecovery = true;
    cb.snd_recover = SeqLocal(cb.snd_nxt.raw);
    lossResponse(cb, st, algo, mss, priorFlight, nowTicks, true);
    if (algo != CongestionAlgo.bbr)
        cb.snd_cwnd = addSat(cb.snd_cwnd, mulExact(3u, mss)); // RFC 6582 reno inflation
    return true;
}

/// Process one positive acknowledgement. The caller has already
/// advanced snd_una; `e` reports the byte deltas. Recovery epochs
/// follow RFC 6582; growth follows the selected algorithm.
void onAck(ref TcpCb cb, ref CcState st, const CongestionAlgo algo, const CcAck e) pure @nogc nothrow
{
    cb.t_dupacks = 0;
    if (st.inRecovery)
    {
        if (cb.snd_una.gt(cb.snd_recover) || cb.snd_una == cb.snd_recover)
        {
            // Full acknowledgement of everything sent at the loss
            // moment (RFC 6582 3.2): exit recovery, cwnd = ssthresh
            // for loss-based controllers only.
            st.inRecovery = false;
            if (algo != CongestionAlgo.bbr)
                cb.snd_cwnd = cb.snd_ssthresh;
            return;
        }
        // RFC 6582 3.4/3.5 partial acknowledgement: cwnd accounts the
        // flight the ACK moved out, plus one segment.
        immutable uint moved = e.priorFlight > e.inFlight ? e.priorFlight - e.inFlight : 0;
        immutable uint want = addSat(moved, mss(e));
        cb.snd_cwnd = cb.snd_cwnd > want ? addSat(subExact(cb.snd_cwnd, moved), mss(e)) : mss(e);
        return;
    }
    switch (algo)
    {
    case CongestionAlgo.newReno:
        // RFC 5681 3.1: slow start below ssthresh, additive growth at
        // or above it.
        if (cb.snd_cwnd < cb.snd_ssthresh)
        {
            immutable uint incSs = e.ackedBytes > e.mss ? e.mss : e.ackedBytes;
            cb.snd_cwnd = addSat(cb.snd_cwnd, incSs);
        }
        else if (cb.snd_cwnd == 0)
            cb.snd_cwnd = mss(e); // nothing to divide by: one segment
        else
        {
            // Floor the increment at one byte: above cwnd = MSS^2 the
            // quotient truncates to zero and growth stalls (ticket
            // b8c0db3996). addSat clamps cwnd at the uint bound.
            immutable uint inc = cast(uint)(cast(ulong) e.mss * e.mss / cb.snd_cwnd);
            cb.snd_cwnd = addSat(cb.snd_cwnd, inc > 0 ? inc : 1);
        }
        break;
    case CongestionAlgo.cubic:
        cubicAck(cb, st, e);
        break;
    case CongestionAlgo.bbr:
        bbrAck(cb, st.bbr, e);
        break;
    default:
        break;
    }
}

/// Handle a retransmission timeout (RFC 5681 3.1: exponential-style
/// backoff to one segment, ssthresh halved) and leave recovery.
void onTimeout(ref TcpCb cb, ref CcState st, const CongestionAlgo algo, const uint mss,
        const uint priorFlight, const ulong nowTicks) pure @nogc nothrow
{
    st.inRecovery = false;
    cb.t_dupacks = 0;
    lossResponse(cb, st, algo, mss, priorFlight, nowTicks, false);
    cb.snd_cwnd = mss;
    if (algo == CongestionAlgo.bbr)
    {
        // BBRv1: a timeout is a severe signal; ProbeRTT re-measures.
        st.bbr.mode = BbrMode.probeRtt;
        st.bbr.probeRttStart = nowTicks;
        st.bbr.probeRttUntil = nowTicks + 200; // 200 ms (1 tick = 1 ms)
        immutable uint fourMss = mulExact(4u, mss);
        cb.snd_cwnd = fourMss < priorFlight ? fourMss : priorFlight;
        if (cb.snd_cwnd < mss)
            cb.snd_cwnd = mss;
    }
}

/// Shared loss response: halve the window (or run the algorithm's
/// own window choice), set ssthresh, and record CUBIC's W_max.
private void lossResponse(ref TcpCb cb, ref CcState st, const CongestionAlgo algo,
        const uint mss, const uint priorFlight, const ulong nowTicks, const bool fast) pure @nogc nothrow
{
    if (mss == 0)
        return;
    final switch (algo)
    {
    case CongestionAlgo.newReno:
        // RFC 5681 3.2 / RFC 6582: ssthresh = max(2*MSS, flight/2).
        immutable uint half = priorFlight / 2 < 2 * mss ? 2 * mss : priorFlight / 2;
        cb.snd_ssthresh = half;
        cb.snd_cwnd = half;
        break;
    case CongestionAlgo.cubic:
        // RFC 8312 4.6 with beta = 0.7. Fast convergence scales the
        // stored W_max by 0.85, while ssthresh derives from current cwnd.
        // Compute products in ulong so high windows do not wrap in uint
        // (ticket f4a2c975cb).
        immutable uint wMss = cb.snd_cwnd / mss;
        immutable uint wmax = wMss < st.wmaxMss ? cast(uint)(mulSat(cast(ulong) wMss, 17UL) / 20UL) : wMss;
        st.wmaxMss = wmax;
        immutable ulong betaMss = mulSat(cast(ulong) wMss, 7UL) / 10UL;
        immutable ulong scaled = mulSat(betaMss, cast(ulong) mss);
        immutable ulong floor = mulSat(2UL, cast(ulong) mss);
        immutable ulong ssthresh = scaled < floor ? floor : scaled;
        cb.snd_ssthresh = ssthresh > uint.max ? uint.max : cast(uint) ssthresh;
        cb.snd_cwnd = cb.snd_ssthresh;
        st.lossTick = nowTicks;
        break;
    case CongestionAlgo.bbr:
        // BBRv1 does not halve cwnd on loss; the model-driven window
        // stands. ssthresh records the event for external observers.
        cb.snd_ssthresh = snd_snd_wnd_floor(cb, priorFlight);
        break;
    }
}

/// BBR keeps ssthresh out of its control law; it stores a flight
/// floor so a peer's window bookkeeping stays monotone.
uint snd_snd_wnd_floor(ref TcpCb cb, const uint priorFlight) pure @nogc nothrow
{
    return priorFlight / 2 < cb.snd_cwnd ? priorFlight / 2 : cb.snd_cwnd;
}

private uint mss(const CcAck e) pure @nogc nothrow
{
    return e.mss;
}

// ---------------------------------------------------------------------------
// RFC 8312 CUBIC
// ---------------------------------------------------------------------------

/// Fixed-point scale for RTT fractions (RFC 8312 recommends fixed-
/// point arithmetic for kernel paths).
enum uint CUBIC_FP = 1024;

/// CUBIC's target window in MSS units at RTT offset t (fixed point):
/// W_cubic(t) = C (t - K)^3 + W_max with C = 0.4 and K^3 = 3 W_max / 4.
uint cubicTargetMss(const uint wmaxMss, const ulong tFp) pure @nogc nothrow
{
    if (wmaxMss == 0)
        return 0;
    immutable ulong kFp = cast(ulong) icbrt(3UL * wmaxMss / 4UL) * CUBIC_FP;
    if (tFp == kFp)
        return wmaxMss;
    // Saturation clamps (ticket b8c0db3996): cap distance before cubing
    // so the cube stays inside ulong, and cap the window sum inside uint.
    if (tFp < kFp)
    {
        immutable ulong d = kFp - tFp;
        immutable ulong dCap = d > 2_000_000UL ? 2_000_000UL : d;
        immutable ulong num = dCap * dCap * dCap;
        immutable ulong sub = num * 2UL / (5UL * CUBIC_FP * CUBIC_FP * CUBIC_FP);
        return wmaxMss > sub ? cast(uint)(wmaxMss - sub) : 0u;
    }
    immutable ulong u = tFp - kFp;
    immutable ulong uCap = u > 2_000_000UL ? 2_000_000UL : u;
    immutable ulong num = uCap * uCap * uCap;
    immutable ulong add = num * 2UL / (5UL * CUBIC_FP * CUBIC_FP * CUBIC_FP);
    immutable ulong sum = cast(ulong) wmaxMss + add;
    return sum > uint.max ? uint.max : cast(uint) sum;
}

/// RFC 8312 5.3 (friendly mode): the Reno-equivalent estimate
/// W_est(t) = W_max beta + 1.5 (t - K) in MSS units, fixed point.
/// The growth term saturates and the estimate clamps at uint.max,
/// so a long loss-free flow cannot overflow the fixed-point sum or
/// halt on the narrowing cast (ticket f01cf298b3).
uint cubicFriendlyMss(const uint wmaxMss, const ulong tFp) pure @nogc nothrow
{
    immutable long k = icbrt(3L * wmaxMss / 4L);
    immutable ulong kFp = cast(ulong) k * CUBIC_FP;
    immutable ulong base = cast(ulong) wmaxMss * 7UL / 10UL * CUBIC_FP;
    if (tFp <= kFp)
        return toExact!uint(base / CUBIC_FP); // grow <= 0: beta * W_max
    immutable ulong grow = mulSat(3UL, tFp - kFp) / 2UL;
    immutable ulong est = addSat(base, grow) / CUBIC_FP;
    return est > uint.max ? uint.max : cast(uint) est;
}

private void cubicAck(ref TcpCb cb, ref CcState st, const CcAck e) pure @nogc nothrow
{
    if (st.wmaxMss == 0)
    {
        // No loss history: plain slow start (RFC 8312 section 4.2).
        if (cb.snd_cwnd < cb.snd_ssthresh)
            cb.snd_cwnd = addSat(cb.snd_cwnd, e.ackedBytes > e.mss ? e.mss : e.ackedBytes);
        else
            cb.snd_cwnd = addSat(cb.snd_cwnd, e.mss);
        return;
    }
    // RTT-boundary update: advance one MSS worth of RTT per window.
    // Zero inputs leave nothing to divide by (ticket b8c0db3996).
    if (e.mss == 0 || e.srttTicks == 0)
        return;
    immutable ulong elapsed = e.nowTicks > st.lossTick ? e.nowTicks - st.lossTick : 0;
    if (elapsed < e.srttTicks)
        return; // inside the first RTT after the loss epoch
    immutable ulong tFp = CUBIC_FP * (elapsed / e.srttTicks);
    immutable uint wMss = cb.snd_cwnd / e.mss;
    immutable uint target = cubicTargetMss(st.wmaxMss, tFp);
    immutable uint friendly = cubicFriendlyMss(st.wmaxMss, tFp);
    immutable bool friendlyRegion = target < friendly; // RFC 8312 5.3
    // The increment saturates at the uint bound: at snd_cwnd ==
    // uint.max with mss == 1 the old addExact halted before the
    // mssCap clamp (ticket f01cf298b3).
    uint next = friendlyRegion ? friendly > wMss ? friendly : addSat(wMss,
            1u) : target > wMss ? target : addSat(wMss, 1u);
    // The cube clamp can hand back a near-UINT_MAX target: keep the
    // byte product inside uint (ticket b8c0db3996).
    immutable uint mssCap = uint.max / e.mss;
    if (next > mssCap)
        next = mssCap;
    if (next > cb.snd_cwnd / e.mss) // never shrink at an RTT boundary
        cb.snd_cwnd = mulExact(next, e.mss);
}

/// Integer cube root (floor), binary search over uint range.
uint icbrt(ulong x) pure @nogc nothrow
{
    if (x == 0)
        return 0;
    ulong lo = 0, hi = 1;
    while (hi * hi * hi <= x && hi < 0x10000)
        hi *= 2;
    while (lo + 1 < hi)
    {
        immutable ulong mid = (lo + hi) / 2;
        if (mid * mid * mid <= x)
            lo = mid;
        else
            hi = mid;
    }
    return cast(uint) lo;
}

// ---------------------------------------------------------------------------
// BBRv1
// ---------------------------------------------------------------------------

/// BBR operating modes (ACM Queue 2017, section 4).
enum BbrMode : ubyte
{
    startup,
    drain,
    probeBw,
    probeRtt,
}

/// BtlBw sliding-window size in rate samples (BBRv1: ten rounds).
enum uint BBR_BW_WINDOW = 10;
/// BBRv1 gain constants in 1/16 units: 2.89 rounds to 46/16.
enum uint BBR_STARTUP_GAIN16 = 46;
enum uint BBR_DRAIN_GAIN16 = 12; // 0.75
/// ProbeBW cycle (PACING_GAIN_CYCLE): 1.25, 0.75, and six 1.0 rounds
/// in 1/16 units (BBRv1 average gain = 1.0).
enum uint[8] BBR_PROBE_GAIN16 = [20, 12, 16, 16, 16, 16, 16, 16];
/// ProbeRTT cadence: every 10 s, for 200 ms (model ticks, 1 ms each).
enum ulong BBR_PROBE_RTT_INTERVAL = 10_000;
enum ulong BBR_PROBE_RTT_DURATION = 200;
/// cwnd cap: twice the BDP plus ten segments (BBRv1 maxBdpGain + slop).
enum uint BBR_CWND_HEADROOM_MSS = 10;

/// BBRv1 model state: bandwidth/RTprop filters plus mode machine.
struct Bbr
{
    BbrMode mode = BbrMode.startup;
    ulong[BBR_BW_WINDOW] bw; // delivered bytes/sec, ring
    uint bwNext;
    ulong btlBwBps; // delivered bytes/sec
    uint rtpropTicks; // min-filtered RTT (0 = unknown yet)
    ulong rtpropStamp; // when rtprop was last refreshed
    ulong delivered; // total delivered bytes
    ulong roundAckedBytes; // bytes acked in the current estimate round
    ulong roundTicks; // elapsed ticks in the current estimate round
    ubyte probePhase;
    ulong probeStart;
    ulong probeRttStart;
    ulong probeRttUntil;
    ulong lastProbeRtt;
    // Pacing schedule (ticket 76650adc30), in 1 ms model ticks.
    ulong pacingNextTick; // earliest tick for the next release
    ulong pacingBudget; // release budget in milli-bytes (1 byte = 1000)
    ulong pacingStamp; // tick the budget was accrued through
    bool pacingIdle = true; // no release scheduled yet: bank one segment
    // Microsecond pacing schedule (ticket cc2574661e).
    ulong pacingNextUs;
    ulong pacingBudgetUs; // release budget in micro-bytes (1 byte = 1_000_000)
    ulong pacingStampUs;
    bool pacingIdleUs = true;

    /// Earliest model tick at which releasing `bytes` is allowed at
    /// the current pacing rate (pacing_gain * BtlBw), and advance the
    /// schedule. Ticks are 1 ms each, matching plat.unikraft.clock.
    /// A sender with no bandwidth model (BtlBw 0) releases at
    /// `nowTicks`. The first release banks one segment of credit, so
    /// an idle sender starts without delay; later releases accrue the
    /// budget at the pacing rate, so their ticks follow the rate
    /// exactly (rounding to whole ticks only shifts a release early
    /// by less than one tick of credit).
    ulong scheduleNextSend(const uint bytes, const ulong nowTicks) pure @nogc nothrow
    {
        immutable ulong rate = bbrPacingRate(this);
        immutable ulong need = cast(ulong) bytes * 1000UL; // milli-bytes
        if (rate == 0 || need == 0)
        {
            pacingNextTick = nowTicks;
            pacingStamp = nowTicks;
            pacingBudget = 0;
            return nowTicks;
        }
        immutable ulong t = pacingNextTick > nowTicks ? pacingNextTick : nowTicks;
        if (pacingIdle)
        {
            // Bank exactly one segment of credit and spend it now.
            pacingIdle = false;
            pacingBudget = 0;
            pacingStamp = t;
            pacingNextTick = t;
            return t;
        }
        // Accrue the budget at the pacing rate; credit caps at one
        // segment so an idle sender does not bank a large burst.
        // The gap can span a long idle flow, so the accrual
        // saturates (ticket f01cf298b3). The clamp below restores
        // the one-segment cap.
        pacingBudget = addSat(pacingBudget, mulSat(rate, t > pacingStamp ? t - pacingStamp : 0));
        if (pacingBudget > need)
            pacingBudget = need;
        if (pacingBudget >= need)
        {
            pacingBudget -= need;
            pacingStamp = t;
            pacingNextTick = t;
            return t;
        }
        // Wait for the deficit: one tick credits `rate` milli-bytes.
        // (deficit - 1) / rate + 1 avoids ulong wrap when rate is large.
        immutable ulong deficit = need - pacingBudget;
        immutable ulong wait = (deficit - 1) / rate + 1;
        pacingBudget = subSat(addSat(pacingBudget, mulSat(wait, rate)), need);
        pacingStamp = t + wait;
        pacingNextTick = t + wait;
        return t + wait;
    }

    /// Microsecond-resolution pacing schedule mirroring scheduleNextSend.
    /// Accrues in micro-bytes (1 byte = 1_000_000) at pacing_gain * BtlBw.
    ulong scheduleNextSendUs(const uint bytes, const ulong nowUs) pure @nogc nothrow
    {
        immutable ulong rate = bbrPacingRate(this);
        immutable ulong need = cast(ulong) bytes * 1_000_000UL;
        if (rate == 0 || need == 0)
        {
            pacingNextUs = nowUs;
            pacingStampUs = nowUs;
            pacingBudgetUs = 0;
            return nowUs;
        }
        immutable ulong t = pacingNextUs > nowUs ? pacingNextUs : nowUs;
        if (pacingIdleUs)
        {
            pacingIdleUs = false;
            pacingBudgetUs = 0;
            pacingStampUs = t;
            pacingNextUs = t;
            return t;
        }
        pacingBudgetUs = addSat(pacingBudgetUs, mulSat(rate, t > pacingStampUs ? t - pacingStampUs : 0));
        if (pacingBudgetUs > need)
            pacingBudgetUs = need;
        if (pacingBudgetUs >= need)
        {
            pacingBudgetUs -= need;
            pacingStampUs = t;
            pacingNextUs = t;
            return t;
        }
        immutable ulong deficit = need - pacingBudgetUs;
        immutable ulong waitUs = (deficit - 1) / rate + 1;
        pacingBudgetUs = subSat(addSat(pacingBudgetUs, mulSat(waitUs, rate)), need);
        pacingStampUs = t + waitUs;
        pacingNextUs = t + waitUs;
        return t + waitUs;
    }
}

/// Bytes/sec delivered over the current ACK grouping (BBR's delivery
/// rate estimate, per-ack simplification documented in the header;
/// one model tick is one millisecond).
private ulong deliveryRate(const CcAck e) pure @nogc nothrow
{
    if (e.srttTicks == 0)
        return 0;
    return cast(ulong) e.ackedBytes * 1000UL / e.srttTicks;
}

/// Filter one sample into the max-filtered window.
private void bwInsert(ref Bbr b, ulong rate) pure @nogc nothrow
{
    b.bw[b.bwNext] = rate;
    b.bwNext = (b.bwNext + 1) % BBR_BW_WINDOW;
    ulong m = 0;
    foreach (x; b.bw)
        if (x > m)
            m = x;
    b.btlBwBps = m;
}

/// BBR's BDP in bytes: BtlBw * RTprop (RTT in ms = ticks).
uint bbrBdp(const Bbr b) pure @nogc nothrow
{
    return toExact!uint(b.btlBwBps * b.rtpropTicks / 1000UL);
}

/// The current pacing gain in 1/16 units.
uint bbrGain16(const Bbr b) pure @nogc nothrow
{
    final switch (b.mode)
    {
    case BbrMode.startup:
        return BBR_STARTUP_GAIN16;
    case BbrMode.drain:
        return BBR_DRAIN_GAIN16;
    case BbrMode.probeBw:
        return BBR_PROBE_GAIN16[b.probePhase];
    case BbrMode.probeRtt:
        return 4; // 0.25 while cwnd is pinned down
    }
}

/// The pacing rate in bytes/sec. `Bbr.scheduleNextSend` turns this
/// rate into release ticks on the 1 ms model clock.
ulong bbrPacingRate(const Bbr b) pure @nogc nothrow
{
    return b.btlBwBps * bbrGain16(b) / 16;
}

private void bbrAck(ref TcpCb cb, ref Bbr b, const CcAck e) pure @nogc nothrow
{
    // Update the RTprop min-filter and expire stale samples after 10 s.
    if (e.srttTicks > 0 && (b.rtpropTicks == 0 || e.srttTicks < b.rtpropTicks
            || e.nowTicks >= b.rtpropStamp + BBR_PROBE_RTT_INTERVAL))
    {
        b.rtpropTicks = e.srttTicks;
        b.rtpropStamp = e.nowTicks;
    }
    immutable ulong rate = deliveryRate(e);
    if (rate > 0)
        bwInsert(b, rate);
    b.delivered = addExact(b.delivered, cast(ulong) e.ackedBytes);
    // ProbeRTT bookkeeping first.
    if (b.mode == BbrMode.probeRtt)
    {
        if (e.nowTicks >= b.probeRttUntil)
        {
            b.mode = BbrMode.probeBw;
            b.probePhase = 0;
            b.probeStart = e.nowTicks;
            b.lastProbeRtt = e.nowTicks;
            cb.snd_cwnd = cwndTarget(b, e.mss);
        }
        else if (e.inFlight <= 4 * e.mss)
        {
            immutable ulong shortUntil = e.nowTicks + BBR_PROBE_RTT_DURATION / 4;
            if (shortUntil < b.probeRttUntil)
                b.probeRttUntil = shortUntil; // shorten only, never extend
        }
        return;
    }
    final switch (b.mode)
    {
    case BbrMode.startup:
        // Exponential-ish growth until 2.89 * BDP delivered.
        if (b.btlBwBps == 0 || b.rtpropTicks == 0)
            return; // no model yet
        immutable ulong bdp = bbrBdp(b);
        if (bdp != 0 && b.delivered >= BBR_STARTUP_GAIN16 * bdp / 16)
            b.mode = BbrMode.drain;
        cb.snd_cwnd = cwndTarget(b, e.mss);
        break;
    case BbrMode.drain:
        if (e.inFlight <= bbrBdp(b))
        {
            b.mode = BbrMode.probeBw;
            b.probePhase = 0;
            b.probeStart = e.nowTicks;
            b.lastProbeRtt = e.nowTicks;
        }
        cb.snd_cwnd = cwndTarget(b, e.mss);
        break;
    case BbrMode.probeBw:
        if (e.nowTicks >= b.probeStart + 2UL * e.srttTicks)
        {
            b.probePhase = cast(ubyte)((b.probePhase + 1) % 8);
            b.probeStart = e.nowTicks;
        }
        cb.snd_cwnd = cwndTarget(b, e.mss);
        break;
    case BbrMode.probeRtt:
        break; // handled above
    }
    // Periodic ProbeRTT (BBRv1: about every 10 s).
    if (b.mode == BbrMode.probeBw && e.nowTicks >= b.lastProbeRtt + BBR_PROBE_RTT_INTERVAL)
    {
        b.mode = BbrMode.probeRtt;
        b.probeRttStart = e.nowTicks;
        b.probeRttUntil = e.nowTicks + BBR_PROBE_RTT_DURATION;
        immutable uint fourSeg = mulExact(4u, e.mss);
        cb.snd_cwnd = fourSeg < e.inFlight ? fourSeg : e.inFlight;
        if (cb.snd_cwnd < e.mss)
            cb.snd_cwnd = e.mss;
    }
}

/// The mode's cwnd target in bytes: gain * BDP, capped at
/// 2 * BDP + 10 * MSS (BBRv1 "max cwnd gain about 2 plus headroom").
/// The gain and headroom products widen to ulong before
/// multiplication, and a target past the uint bound clamps instead
/// of halting on the narrowing cast (ticket f01cf298b3).
private uint cwndTarget(const Bbr b, const uint mss) pure @nogc nothrow
{
    immutable uint bdp = bbrBdp(b);
    if (bdp == 0)
        return mss > 0 ? mss : 1; // no model yet: one segment (ticket
    // b8c0db3996: the mode branches assign this straight to snd_cwnd)
    immutable ulong t = cast(ulong) bdp * bbrGain16(b) / 16;
    immutable ulong cap = 2UL * bdp + cast(ulong) BBR_CWND_HEADROOM_MSS * mss;
    immutable ulong mssFloor = mss > 0 ? mss : 1;
    immutable ulong v = t < cap ? t : cap;
    immutable ulong r = v > mssFloor ? v : mssFloor;
    return r > uint.max ? uint.max : cast(uint) r;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

private TcpCb rtestCb(uint cwnd, uint mss) pure @nogc nothrow
{
    TcpCb cb;
    cb.snd_cwnd = cwnd;
    cb.snd_ssthresh = 1_073_725_440;
    cb.snd_una = SeqLocal(0);
    cb.snd_nxt = SeqLocal(cwnd);
    cb.snd_max = SeqLocal(cwnd);
    cb.snd_recover = SeqLocal(0);
    return cb;
}

@("RFC 6582 Appendix A: NewReno fast recovery end to end")
unittest
{
    // MSS 500, cwnd 4000, flight 4000. Three duplicate ACKs trigger
    // fast retransmit; a partial ACK then a full ACK finish recovery.
    TcpCb cb = rtestCb(4000, 500);
    CcState st;
    enum uint m = 500;
    assert(!onDupAck(cb, st, CongestionAlgo.newReno, m, 4000, 0));
    assert(!onDupAck(cb, st, CongestionAlgo.newReno, m, 4000, 1));
    assert(onDupAck(cb, st, CongestionAlgo.newReno, m, 4000, 2));
    assert(cb.snd_ssthresh == 2000); // max(2*MSS, flight/2)
    assert(cb.snd_cwnd == 3500); // ssthresh + 3*MSS (RFC 6582 A.1)
    assert(st.inRecovery && cb.snd_recover == SeqLocal(4000));
    // A.3: partial ack moved 1000 bytes of flight out.
    onAck(cb, st, CongestionAlgo.newReno, CcAck(1000, 3500, 2500, m, 100, 10));
    assert(cb.snd_cwnd == 3000); // 3500 - 1000 + 500
    // A.4: another duplicate ack inflates by one segment.
    assert(!onDupAck(cb, st, CongestionAlgo.newReno, m, 2500, 12));
    assert(cb.snd_cwnd == 3500);
    // Full ack past recover (RFC 6582 3.5): cwnd = ssthresh.
    cb.snd_una = SeqLocal(4001);
    onAck(cb, st, CongestionAlgo.newReno, CcAck(1500, 2000, 500, m, 100, 20));
    assert(!st.inRecovery && cb.snd_cwnd == 2000);
}

@("RFC 5681 slow start and congestion avoidance growth")
unittest
{
    TcpCb cb = rtestCb(2000, 1000);
    cb.snd_ssthresh = 8000;
    CcState st;
    // Slow start: one MSS credited per full-segment ack.
    onAck(cb, st, CongestionAlgo.newReno, CcAck(1000, 2000, 1000, 1000, 10, 0));
    assert(cb.snd_cwnd == 3000);
    // Congestion avoidance at/above ssthresh: += MSS*MSS/cwnd.
    cb.snd_cwnd = 8000;
    onAck(cb, st, CongestionAlgo.newReno, CcAck(1000, 8000, 7000, 1000, 10, 1));
    assert(cb.snd_cwnd == 8125); // += 1_000_000/8000 = 125
}

@("icbrt matches integer cubes")
unittest
{
    assert(icbrt(0) == 0);
    assert(icbrt(64) == 4);
    assert(icbrt(65) == 4);
    assert(icbrt(3 * 100 / 4) == 4); // K for Wmax = 100 MSS
    assert(icbrt(8000) == 20);
    assert(icbrt(27_000) == 30);
}

@("CUBIC reaches W_max at K and grows beyond it (RFC 8312)")
unittest
{
    // Wmax = 1000 MSS -> K = cbrt(750) = 9.
    immutable uint wmax = 1000;
    immutable ulong kFp = icbrt(3 * wmax / 4) * 1024;
    assert(cubicTargetMss(wmax, kFp) == wmax); // W_cubic(K) = Wmax
    // Concave region (RFC 8312 4.1): W_max - C * (K - t)^3 ramps up to Wmax.
    immutable uint t0 = cubicTargetMss(wmax, 0);
    immutable uint tHalf = cubicTargetMss(wmax, kFp / 2);
    assert(t0 == 709); // 1000 - (9^3 * 2 / 5)
    assert(tHalf > t0 && tHalf < wmax);
    assert(cubicTargetMss(wmax, 2 * kFp) > wmax); // t = 2K: growth
    // Friendly-mode estimate at t = K equals Wmax * beta.
    assert(cubicFriendlyMss(wmax, kFp) == wmax * 7 / 10);
}

@("CUBIC loss response sets ssthresh to beta * Wmax")
unittest
{
    TcpCb cb = rtestCb(100_000, 1000); // 100 MSS in flight
    CcState st;
    assert(!onDupAck(cb, st, CongestionAlgo.cubic, 1000, 100_000, 0));
    assert(!onDupAck(cb, st, CongestionAlgo.cubic, 1000, 100_000, 1));
    assert(onDupAck(cb, st, CongestionAlgo.cubic, 1000, 100_000, 2));
    assert(cb.snd_ssthresh == 70_000); // 100 * 0.7 * 1000
    assert(st.wmaxMss == 100);
    assert(cb.snd_cwnd == 70_000 + 3000); // inflation applies to cubic too
}

@("BBR startup: 2.89 gain, BDP model, and drain handoff")
unittest
{
    TcpCb cb = rtestCb(50_000, 1500);
    CcState st;
    // One sample: 10 segments acked over one srtt of 40 ticks.
    onAck(cb, st, CongestionAlgo.bbr, CcAck(15_000, 60_000, 45_000, 1500, 40, 1));
    assert(st.bbr.btlBwBps == 375_000); // 15000 bytes over 40 ms
    assert(st.bbr.rtpropTicks == 40);
    assert(bbrBdp(st.bbr) == 15_000); // BDP = 375 kB/s * 40 ms
    assert(bbrGain16(st.bbr) == 46); // startup gain
    assert(bbrPacingRate(st.bbr) == st.bbr.btlBwBps * 46 / 16);
    // After 2.89 * BDP delivered, drain starts at 0.75 gain.
    st.bbr.delivered = 0;
    foreach (i; 0 .. 3)
        onAck(cb, st, CongestionAlgo.bbr, CcAck(15_000, 60_000, 45_000, 1500, 40, 2 + i));
    assert(st.bbr.mode == BbrMode.drain);
    assert(bbrGain16(st.bbr) == 12); // 0.75
}

@("BBR probe phases and ProbeRTT cadence")
unittest
{
    TcpCb cb = rtestCb(50_000, 1500);
    CcState st;
    onAck(cb, st, CongestionAlgo.bbr, CcAck(15_000, 60_000, 45_000, 1500, 40, 1));
    st.bbr.mode = BbrMode.probeBw;
    st.bbr.probePhase = 0;
    st.bbr.probeStart = 0;
    st.bbr.lastProbeRtt = 0;
    // Advance 2*RTT per ack: the gain cycle walks the eight phases
    // (seven advances after the initial 2-RTT wait).
    foreach (k; 0 .. 8)
        onAck(cb, st, CongestionAlgo.bbr, CcAck(1500, 50_000, 48_500, 1500, 40, 1 + 80 * k));
    assert(st.bbr.mode == BbrMode.probeBw && st.bbr.probePhase == 7);
    // The 10 s cadence enters ProbeRTT, pinning cwnd to four segments.
    onAck(cb, st, CongestionAlgo.bbr, CcAck(1500, 50_000, 48_500, 1500, 40, 10_001));
    assert(st.bbr.mode == BbrMode.probeRtt);
    assert(cb.snd_cwnd == 4 * 1500);
    // After the 200 ms window the sender returns to ProbeBW.
    onAck(cb, st, CongestionAlgo.bbr, CcAck(1500, 20_000, 4 * 1500, 1500, 40, 10_401));
    assert(st.bbr.mode == BbrMode.probeBw && st.bbr.probePhase == 0);
    // The first 375 kB/s sample has aged out of the ten-sample max
    // filter by now: the model re-baselines to the current 37.5 kB/s
    // delivery rate, BDP 1500, gain 1.25.
    assert(cb.snd_cwnd == 1875);
}

@("timeout leaves recovery and drops cwnd to one segment")
unittest
{
    TcpCb cb = rtestCb(3500, 500);
    CcState st;
    st.inRecovery = true;
    onTimeout(cb, st, CongestionAlgo.newReno, 500, 4000, 0);
    assert(!st.inRecovery && cb.snd_cwnd == 500 && cb.snd_ssthresh == 2000);
}

// Pacing schedule (ticket 76650adc30). All models below use the
// sample 15000 bytes acked over one srtt of 40 ticks: BtlBw
// 375000 B/s, so one 1500-byte segment needs 1_500_000 milli-bytes
// of budget and each 1 ms tick credits pacing_rate milli-bytes.

/// A BBR model with BtlBw 375 kB/s and RTprop 40 ticks, still in
/// STARTUP (15000 delivered is below the 2.89 * BDP drain point).
private CcState pacedState() pure @nogc nothrow
{
    TcpCb cb = rtestCb(50_000, 1500);
    CcState st;
    onAck(cb, st, CongestionAlgo.bbr, CcAck(15_000, 60_000, 45_000, 1500, 40, 1));
    assert(st.bbr.btlBwBps == 375_000 && st.bbr.mode == BbrMode.startup);
    return st;
}

@("BBR STARTUP pacing releases follow 2.875 * BtlBw on 1 ms ticks")
unittest
{
    CcState st = pacedState();
    assert(st.pacingRateBps(CongestionAlgo.bbr) == 1_078_125); // 375000 * 46/16
    // Burst of seven segments offered at tick 0. The first release
    // banks one segment of idle credit; the rest follow the rate:
    // segment k releases at ceil(k * 1_500_000 / 1_078_125).
    immutable ulong[7] want = [0, 2, 3, 5, 6, 7, 9];
    foreach (k; 0 .. 7)
        assert(st.paceSegment(CongestionAlgo.bbr, 1500, 0) == want[k]);
    assert(st.pacingNextSendTick(CongestionAlgo.bbr) == 9);
    // Between releases the schedule blocks: hold burst sends.
    st = pacedState();
    assert(st.paceSegment(CongestionAlgo.bbr, 1500, 0) == 0);
    assert(st.paceSegment(CongestionAlgo.bbr, 1500, 0) == 2);
    assert(!st.pacingAllows(CongestionAlgo.bbr, 1));
    assert(st.pacingAllows(CongestionAlgo.bbr, 2));
    // After an idle gap the sender banks one segment of credit and
    // releases immediately, then resumes the paced interval.
    assert(st.paceSegment(CongestionAlgo.bbr, 1500, 10_000) == 10_000);
    assert(st.paceSegment(CongestionAlgo.bbr, 1500, 10_000) == 10_002);
}

@("BBR DRAIN pacing releases follow 0.75 * BtlBw on 1 ms ticks")
unittest
{
    CcState st = pacedState();
    st.bbr.mode = BbrMode.drain;
    assert(st.pacingRateBps(CongestionAlgo.bbr) == 281_250); // 375000 * 12/16
    // need / rate = 1_500_000 / 281_250 = 16/3 ticks per segment.
    immutable ulong[5] want = [0, 6, 11, 16, 22];
    foreach (k; 0 .. 5)
        assert(st.paceSegment(CongestionAlgo.bbr, 1500, 0) == want[k]);
}

@("BBR ProbeBW pacing releases follow the gain cycle on 1 ms ticks")
unittest
{
    CcState st = pacedState();
    st.bbr.mode = BbrMode.probeBw;
    st.bbr.probePhase = 0;
    assert(st.pacingRateBps(CongestionAlgo.bbr) == 468_750); // 375000 * 20/16
    // need / rate = 3.2 ticks per segment at the 1.25 gain phase:
    // segment k releases at ceil(k * 3.2), so 4, then every 3 ticks.
    immutable ulong[5] want = [0, 4, 7, 10, 13];
    foreach (k; 0 .. 5)
        assert(st.paceSegment(CongestionAlgo.bbr, 1500, 0) == want[k]);
    // The 0.75 phase (gain 12) matches the DRAIN interval exactly:
    // 1_500_000 / 281_250 = 16/3, releasing every 6, 5, 5 ticks.
    st.bbr.probePhase = 1;
    assert(st.pacingRateBps(CongestionAlgo.bbr) == 281_250);
    // Cruise phases (gain 16 = 1.0) pace at BtlBw.
    st.bbr.probePhase = 2;
    assert(st.pacingRateBps(CongestionAlgo.bbr) == 375_000);
}

@("BBR ProbeRTT pacing releases follow 0.25 * BtlBw on 1 ms ticks")
unittest
{
    CcState st = pacedState();
    st.bbr.mode = BbrMode.probeRtt;
    assert(st.pacingRateBps(CongestionAlgo.bbr) == 93_750); // 375000 * 4/16
    // need / rate = 16 exactly: one 1500-byte segment per 16 ms.
    immutable ulong[4] want = [0, 16, 32, 48];
    foreach (k; 0 .. 4)
        assert(st.paceSegment(CongestionAlgo.bbr, 1500, 0) == want[k]);
    // No bandwidth model yet: releases are unpaced.
    st.reset();
    assert(st.pacingRateBps(CongestionAlgo.bbr) == 0);
    assert(st.paceSegment(CongestionAlgo.bbr, 1500, 7) == 7);
    assert(st.pacingAllows(CongestionAlgo.bbr, 7));
    assert(st.pacingNextSendTick(CongestionAlgo.bbr) == 7);
}

@("NewReno and CUBIC senders are unpaced")
unittest
{
    CcState st;
    foreach (algo; [CongestionAlgo.newReno, CongestionAlgo.cubic])
    {
        assert(st.pacingRateBps(algo) == 0);
        assert(st.pacingAllows(algo, 0));
        assert(st.paceSegment(algo, 1500, 42) == 42);
        assert(st.pacingNextSendTick(algo) == 0);
    }
}

@("BBR ProbeRTT exits despite frequent low-inflight ACKs and expires rtprop")
unittest
{
    TcpCb cb = rtestCb(50_000, 1500);
    CcState st;
    onAck(cb, st, CongestionAlgo.bbr, CcAck(15_000, 60_000, 45_000, 1500, 40, 1));
    st.bbr.mode = BbrMode.probeRtt;
    st.bbr.probeRttStart = 100;
    st.bbr.probeRttUntil = 100 + BBR_PROBE_RTT_DURATION;
    // ACKs every 10 ms with inFlight <= 4 * mss must not livelock ProbeRTT.
    bool exited = false;
    for (ulong t = 110; t <= 100 + BBR_PROBE_RTT_DURATION; t += 10)
    {
        onAck(cb, st, CongestionAlgo.bbr, CcAck(1500, 6000, 3000, 1500, 40, t));
        if (st.bbr.mode != BbrMode.probeRtt)
        {
            exited = true;
            break;
        }
    }
    assert(exited && st.bbr.mode == BbrMode.probeBw);
    // RTprop refreshes after BBR_PROBE_RTT_INTERVAL even when RTT rises.
    assert(st.bbr.rtpropTicks == 40);
    onAck(cb, st, CongestionAlgo.bbr, CcAck(1500, 10_000, 8500, 1500, 75,
            1 + BBR_PROBE_RTT_INTERVAL));
    assert(st.bbr.rtpropTicks == 75);
}

@("CUBIC fast convergence keeps ssthresh at 0.7 * cwnd and guards mss == 0")
unittest
{
    TcpCb cb = rtestCb(100_000, 1000);
    CcState st;
    st.wmaxMss = 120; // current cwnd (100 MSS) < previous W_max (120 MSS)
    assert(!onDupAck(cb, st, CongestionAlgo.cubic, 1000, 100_000, 0));
    assert(!onDupAck(cb, st, CongestionAlgo.cubic, 1000, 100_000, 1));
    assert(onDupAck(cb, st, CongestionAlgo.cubic, 1000, 100_000, 2));
    assert(st.wmaxMss == 85); // 100 * 0.85
    assert(cb.snd_ssthresh == 70_000); // 100 * 0.7 * 1000, not 59_500
    // Zero MSS does not divide by zero.
    cb.t_dupacks = 0;
    st.inRecovery = false;
    lossResponse(cb, st, CongestionAlgo.cubic, 0, 100_000, 10, true);
}

@("onAck exits recovery at snd_recover and preserves BBR cwnd")
unittest
{
    TcpCb cb = rtestCb(4000, 500);
    cb.snd_ssthresh = 2000;
    cb.snd_recover = SeqLocal(4000);
    cb.snd_una = SeqLocal(4000); // equal to snd_recover
    CcState st;
    st.inRecovery = true;
    onAck(cb, st, CongestionAlgo.newReno, CcAck(500, 2000, 1500, 500, 20, 10));
    assert(!st.inRecovery && cb.snd_cwnd == 2000);

    cb = rtestCb(9000, 1500);
    cb.snd_ssthresh = 3000;
    cb.snd_recover = SeqLocal(9000);
    cb.snd_una = SeqLocal(9000);
    st.reset();
    st.inRecovery = true;
    onAck(cb, st, CongestionAlgo.bbr, CcAck(1500, 9000, 7500, 1500, 20, 10));
    assert(!st.inRecovery && cb.snd_cwnd == 9000);
}

@("BBR sub-ms microsecond pacing spaces 100 MB/s segments at 15 us")
unittest
{
    CcState st;
    // In startup gain = 46/16; choose btlBwBps so pacing rate is 100_000_000 B/s.
    // Set probeBw phase 2 (gain = 16/16 = 1.0) for exact 100 MB/s rate.
    st.bbr.mode = BbrMode.probeBw;
    st.bbr.probePhase = 2;
    st.bbr.btlBwBps = 100_000_000UL;
    assert(st.pacingRateBps(CongestionAlgo.bbr) == 100_000_000UL);

    // First segment releases immediately at t=0; next 9 follow at 15 us spacing.
    foreach (k; 0 .. 10)
        assert(st.paceSegmentUs(CongestionAlgo.bbr, 1500, 0) == cast(ulong) k * 15UL);
    assert(st.pacingNextSendUs(CongestionAlgo.bbr) == 135UL);
    assert(!st.pacingAllowsUs(CongestionAlgo.bbr, 134UL));
    assert(st.pacingAllowsUs(CongestionAlgo.bbr, 135UL));

    // After a long idle gap, at most one segment of credit is banked.
    assert(st.paceSegmentUs(CongestionAlgo.bbr, 1500, 10_000_000UL) == 10_000_000UL);
    assert(st.paceSegmentUs(CongestionAlgo.bbr, 1500, 10_000_000UL) == 10_000_015UL);

    // NewReno and CUBIC remain unpaced in microsecond API.
    foreach (algo; [CongestionAlgo.newReno, CongestionAlgo.cubic])
    {
        assert(st.pacingAllowsUs(algo, 0));
        assert(st.paceSegmentUs(algo, 1500, 77UL) == 77UL);
        assert(st.pacingNextSendUs(algo) == 0);
    }
}
