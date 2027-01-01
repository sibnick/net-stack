/**
 * Flat CTFE-synthesized model output and timer bridge (tickets 531cc82d4b, 372e7078a3).
 *
 * The POSIX shim routes established-state output segments and timer
 * expiries through the flat CTFE-generated HOL4/Lem transitions in
 * `netkraft.meta.flat` (`tcp_output_really`, `enqueue_or_fail_sock`,
 * `timer_tt_rexmt_1`, `timer_tt_rexmtsyn_1`, `timer_tt_persist_1`,
 * `timer_tt_keep_1`, and `timer_tt_2msl_1`).
 *
 * All state lives in caller-owned stack structs with zero global
 * mutable state and zero arena `Value` maps.
 *
 * License: distributed under the terms in LICENSE.
 */

module netkraft.net.tcp.model_output;

import netkraft.meta.compiler : RuleEvent;
import netkraft.meta.config : TargetArch;
public import netkraft.meta.flat : FlatRstAction, FlatSegmentIn, FlatSegmentOut,
    FlatSocketState, FlatTransitionResult, flatInitSocketState, flatAllowChallengeAck;
import netkraft.meta.flat : flatDeliverDrop, flatDeliverPassiveOpen,
    flatDeliverSegment, flatDispatchEvent, flatEvalRst, flatOutputSegment;
import netkraft.net.tcp.seq : SeqForeign, SeqLocal;
import netkraft.net.tcp.tcb : OptNat, RexmtTimer;
import netkraft.net.wire.endian : readU32BE;
import netkraft.proto.types : RexmtMode, TcpState;

@safe @nogc nothrow:

/// The shim's pinned segment MSS: the model's cb.t_maxseg.
enum POSIX_TCP_MSS_BYTES = 1460;

/// One output segment produced by the flat model relations,
/// in the shape the shim's frame builder consumes.
struct ModelSegment
{
    uint seq; /// model snd_nxt' (TCP1_auxFns.lem 1814)
    uint ack; /// model rcv_nxt
    ubyte flags; /// wire flag bits
    ushort win; /// scaled receive-window advertisement
    ubyte[POSIX_TCP_MSS_BYTES] data; /// payload bytes from the model sendq
    size_t dataLen; /// count of data bytes
}

/// BSD state snapshot of one shim slot, as the model needs it.
struct ModelSockState
{
    ubyte[4] localIp;
    ubyte[4] peerIp;
    ubyte[4] netmask; /// the local subnet mask (route and localnet views)
    ushort localPort;
    ushort peerPort;
    uint iss; /// initial send sequence
    uint sndUna; /// first unacknowledged send sequence
    uint sndNxt; /// next send sequence
    uint sndWnd; /// peer-advertised window
    uint rcvNxt; /// next receive sequence
    uint rcvBuf; /// receive buffer size (sf.n SO_RCVBUF)
    uint rcvWnd; /// advertised free receive space (rcv_adv - rcv_nxt)
    uint tMaxseg; /// cb.t_maxseg
    ulong nowMs; /// model ticks (the shim clock is one tick per ms)
    const(ubyte)[] sndq; /// queued octets from snd_una: ring head part
    const(ubyte)[] sndq2; /// ring wrap part of sndq (empty when unwrapped)
    bool probe; /// BSD window_probe: a closed send window still probes
}

/// Outcome of one flat CTFE timer transition dispatch. This is a
/// segment-only bridge. POSIX post-state and timing deviations are
/// recorded in docs/posix-timer-policy.md.
struct ModelTimerOutcome
{
    bool matched;
    bool closeSocket;
    bool hasSegment;
    bool hasMss;
    ModelSegment seg;
}

/// Computes an output segment on caller-owned flat state. Returns true
/// when the model routes and enqueues a segment, or false when it drops.
bool modelOutputSegment(ref const ModelSockState q, out ModelSegment seg)
{
    return modelOutputSegmentForState(q, TcpState.ESTABLISHED, seg);
}

/// Evaluates output in an explicit TCP state. CLOSE_WAIT uses the same
/// output relation as ESTABLISHED, including its FIN transition rules.
bool modelOutputSegmentForState(ref const ModelSockState q, TcpState st, out ModelSegment seg)
{
    seg = ModelSegment.init;
    if (q.rcvBuf < q.rcvWnd || q.tMaxseg == 0)
        return false;

    FlatSocketState fs = buildFlatState(q, st);
    FlatSegmentOut fseg;
    if (!flatOutputSegment(fs, q.probe, fseg))
        return false;
    copyFlatSeg(fseg, seg);
    return true;
}

/// Evaluates `timer_tt_2msl_1` on flat state for a TIME_WAIT deadline.
bool modelTick2Msl(ulong expireMs, ulong nowMs, out bool expired)
{
    FlatSocketState fs = flatInitSocketState(TargetArch.bsd, 1);
    fs.st = TcpState.TIME_WAIT;
    fs.cb.tt_2msl.arm(expireMs);
    fs.nowTicks = nowMs;

    FlatSegmentIn emptySeg;
    FlatSegmentOut fseg;
    immutable FlatTransitionResult res = flatDispatchEvent(fs,
            RuleEvent.timer_tt_2msl, emptySeg, fseg);
    expired = res.matched && res.closeSocket;
    return res.matched;
}

/// Evaluates `timer_tt_rexmtsyn_1` or `timer_tt_rexmt_1` on flat state.
bool modelTickRexmt(ref const ModelSockState q, TcpState st, ref const RexmtTimer tt,
        out ModelTimerOutcome outcome)
{
    outcome = ModelTimerOutcome.init;
    if (q.rcvBuf < q.rcvWnd || q.tMaxseg == 0)
        return false;

    FlatSocketState fs = buildFlatState(q, st);
    fs.cb.t_advmss = OptNat.some(q.tMaxseg);
    fs.cb.tt_rexmt = tt;
    if (st == TcpState.SYN_RECEIVED)
        fs.cb.tt_rexmt.mode = RexmtMode.Rexmt;

    immutable RuleEvent ev = st == TcpState.SYN_SENT
        ? RuleEvent.timer_tt_rexmtsyn : RuleEvent.timer_tt_rexmt;

    FlatSegmentIn emptySeg;
    FlatSegmentOut fseg;
    immutable FlatTransitionResult res = flatDispatchEvent(fs, ev, emptySeg, fseg);
    fillOutcome(res, fseg, outcome);
    return res.matched;
}

/// Evaluates `timer_tt_persist_1` on flat state. Set `bareAck` when
/// emitting a pure zero-window ACK without probing one payload byte.
bool modelTickPersist(ref const ModelSockState q, ulong deadlineMs, bool bareAck,
        out ModelTimerOutcome outcome)
{
    outcome = ModelTimerOutcome.init;
    if (q.rcvBuf < q.rcvWnd || q.tMaxseg == 0)
        return false;

    FlatSocketState fs = buildFlatState(q, TcpState.ESTABLISHED);
    if (bareAck)
    {
        fs.sndq = null;
        fs.sndq2 = null;
    }
    fs.cb.tt_rexmt.arm(RexmtMode.Persist, 0, deadlineMs);

    FlatSegmentIn emptySeg;
    FlatSegmentOut fseg;
    immutable FlatTransitionResult res = flatDispatchEvent(fs,
            RuleEvent.timer_tt_persist, emptySeg, fseg);
    fillOutcome(res, fseg, outcome);
    return res.matched;
}

/// Evaluates `timer_tt_keep_1` on flat state.
bool modelTickKeep(ref const ModelSockState q, ulong deadlineMs, out ModelTimerOutcome outcome)
{
    outcome = ModelTimerOutcome.init;
    if (q.rcvBuf < q.rcvWnd || q.tMaxseg == 0)
        return false;

    FlatSocketState fs = buildFlatState(q, TcpState.ESTABLISHED);
    fs.cb.tt_keep.arm(deadlineMs);

    FlatSegmentIn emptySeg;
    FlatSegmentOut fseg;
    immutable FlatTransitionResult res = flatDispatchEvent(fs,
            RuleEvent.timer_tt_keep, emptySeg, fseg);
    fillOutcome(res, fseg, outcome);
    return res.matched;
}

private FlatSocketState buildFlatState(ref const ModelSockState q, TcpState st) pure @nogc nothrow
{
    FlatSocketState fs = flatInitSocketState(TargetArch.bsd, 1);
    immutable uint lip = readU32BE(q.localIp);
    immutable uint pip = readU32BE(q.peerIp);
    immutable uint mask = readU32BE(q.netmask);

    // Clamp unscaled receive window to 65535 so tcp_output_really stays valid.
    immutable uint rcvWnd = q.rcvWnd > 65_535u ? 65_535u : q.rcvWnd;
    immutable uint rcvBuf = q.rcvBuf > 65_535u ? 65_535u : q.rcvBuf;
    immutable uint safeBuf = rcvBuf < rcvWnd ? rcvWnd : rcvBuf;

    fs.st = st;
    fs.hasLocalIp = true;
    fs.localIp = lip;
    fs.hasPeerIp = true;
    fs.peerIp = pip;
    fs.hasLocalPort = true;
    fs.localPort = q.localPort;
    fs.hasPeerPort = true;
    fs.peerPort = q.peerPort;

    fs.hasLocalIf = true;
    fs.localIfIp = lip;
    fs.localNetmask = mask;
    fs.ifUp = true;
    fs.hasRoute = true;

    fs.cb.iss = SeqLocal(q.iss);
    fs.cb.snd_una = SeqLocal(q.sndUna);
    fs.cb.snd_nxt = SeqLocal(q.sndNxt);
    fs.cb.snd_max = SeqLocal(q.sndNxt);
    fs.cb.snd_wnd = q.sndWnd;
    fs.cb.rcv_nxt = SeqForeign(q.rcvNxt);
    fs.cb.rcv_adv = SeqForeign(q.rcvNxt + rcvWnd);
    fs.cb.rcv_wnd = rcvWnd;
    fs.cb.t_maxseg = q.tMaxseg;
    fs.cb.last_ack_sent = SeqForeign(q.rcvNxt);

    fs.rcvBuf = safeBuf;
    fs.rcvqLen = safeBuf - rcvWnd;
    fs.sndq = q.sndq;
    fs.sndq2 = q.sndq2;
    fs.nowTicks = q.nowMs;
    return fs;
}

private void copyFlatSeg(ref const FlatSegmentOut src, out ModelSegment dst) pure @nogc nothrow
{
    dst.seq = src.seq;
    dst.ack = src.ack;
    dst.flags = src.flags;
    dst.win = src.win;
    immutable size_t n = src.dataLen <= dst.data.length ? src.dataLen : dst.data.length;
    if (n > 0)
        dst.data[0 .. n] = src.data[0 .. n];
    dst.dataLen = n;
}

private void fillOutcome(ref const FlatTransitionResult res,
        ref const FlatSegmentOut fseg, out ModelTimerOutcome outcome) pure @nogc nothrow
{
    outcome.matched = res.matched;
    outcome.closeSocket = res.closeSocket;
    outcome.hasSegment = res.hasSegmentOut;
    outcome.hasMss = fseg.hasMss;
    if (res.hasSegmentOut)
        copyFlatSeg(fseg, outcome.seg);
}

/// Evaluates `deliver_in_4` drop predicates on flat interface/segment state.
FlatTransitionResult modelDeliverDrop(ref FlatSocketState fs, ref const(FlatSegmentIn) fseg)
{
    return flatDeliverDrop(fs, fseg);
}

/// Evaluates an inbound RST segment through RFC 5961 section 3.2 and RFC 1337.
FlatRstAction modelEvalRst(ref FlatSocketState fs, ref const(FlatSegmentIn) fseg,
        out FlatSegmentOut segOut, out FlatTransitionResult res)
{
    res = FlatTransitionResult.init;
    return flatEvalRst(fs, fseg, segOut, res);
}

/// Evaluates `deliver_in_1` passive open in LISTEN or SYN reuse in TIME_WAIT.
FlatTransitionResult modelDeliverIn1(ref const(FlatSocketState) listenSock,
        ref const(FlatSegmentIn) fseg, out FlatSocketState childSock, out FlatSegmentOut segOut)
{
    return flatDeliverPassiveOpen(listenSock, fseg, childSock, segOut);
}

/// Evaluates `deliver_in_2` / `deliver_in_3` on connected, SYN_SENT, or TIME_WAIT flat state.
FlatTransitionResult modelDeliverSegment(ref FlatSocketState fs,
        ref const(FlatSegmentIn) fseg, out FlatSegmentOut segOut)
{
    return flatDeliverSegment(fs, fseg, segOut);
}
