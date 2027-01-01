/// Flat CTFE transition synthesis engine for NetKraft (ticket a0e4e6adfe).
///
/// Lowers compiled HOL4/Lem rules from `SYNTH_*` tables onto compact,
/// caller-owned structs (`FlatSocketState`, `FlatSegmentIn`,
/// `FlatSegmentOut`, `FlatTransitionResult`) via CTFE string mixins.
/// Uses zero `__gshared` mutable state and zero arena `Value` maps.
/// Every generated function is `@safe @nogc nothrow` and `-betterC` clean.
module netkraft.meta.flat;

public import netkraft.proto.types;
public import netkraft.net.tcp.tcb;
import netkraft.meta.compiler;
import netkraft.meta.config;
import netkraft.net.tcp.options : pawsAccept;
import netkraft.net.tcp.seq;
import netkraft.net.wire.headers : TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TCP_URG;

@safe @nogc nothrow
{

    /// Maximum TCP payload bytes carried in one `FlatSegmentOut`.
    enum size_t FLAT_MAX_PAYLOAD = 1460;

    /// Caller-owned flat TCP socket and host-interface context.
    /// Replaces the arena `Sock` / `TCP_Sock` / `ifds` / `rttab` maps.
    struct FlatSocketState
    {
        TcpState st = TcpState.CLOSED;
        TcpCb cb = initialTcpCb();

        bool hasLocalIp;
        uint localIp;
        bool hasLocalPort;
        ushort localPort;
        bool hasPeerIp;
        uint peerIp;
        bool hasPeerPort;
        ushort peerPort;

        SoftError error = SoftError.none;
        bool cantsndmore;
        bool cantrcvmore;

        const(ubyte)[] sndq;
        const(ubyte)[] sndq2;
        uint rcvqLen;
        uint rcvBuf = 57_344;
        bool hasSndUrp;
        uint sndurp;

        bool hasLocalIf = true;
        uint localIfIp;
        uint localNetmask = 0xFF00_0000u;
        bool ifUp = true;
        bool hasRoute = true;

        ulong nowTicks;
        uint tickScale = 1;
        bool relativeSlowTimer = false;
        TargetArch arch = TargetArch.bsd;

        // Receive-path state for deliver_in_1 / deliver_in_2 / deliver_in_3.
        ulong tsRecentAgeStart;
        ulong pawsWindowTicks = 24UL * 86_400_000UL;
        uint listenBacklog;
        uint listenBacklogMax;
        uint nextIss;
        bool hasFid = true;
        bool finSent;
        bool immediateAck = false;

        // RFC 5961 section 4: per-connection challenge-ACK budget
        // stamp. One challenge ACK per connection per second. The
        // ulong.max default means "never sent". [Ticket b95ce8f8d8]
        ulong lastChallengeAckMs = ulong.max;
    }

    /// Caller-owned flat inbound TCP segment descriptor.
    struct FlatSegmentIn
    {
        bool hasSrcIp = true;
        uint srcIp;
        bool hasDstIp = true;
        uint dstIp;
        bool hasSrcPort = true;
        ushort srcPort;
        bool hasDstPort = true;
        ushort dstPort;
        uint seq;
        uint ack;
        ubyte flags;
        ushort win;
        ushort urp;
        bool hasMss;
        ushort mss;
        bool hasWs;
        ubyte ws;
        bool hasTs;
        uint tsVal;
        uint tsEcr;
        const(ubyte)[] data;
    }

    /// Caller-owned flat outbound TCP segment buffer.
    struct FlatSegmentOut
    {
        uint localIp;
        uint peerIp;
        ushort localPort;
        ushort peerPort;
        uint seq;
        uint ack;
        ubyte flags;
        ushort win;
        ushort urp;
        bool hasMss;
        ushort mss;
        bool hasWs;
        ubyte ws;
        bool hasTs;
        uint tsVal;
        uint tsEcr;
        ubyte[FLAT_MAX_PAYLOAD] data;
        size_t dataLen;
    }

    /// Compact outcome of one flat synthesized transition dispatch.
    struct FlatTransitionResult
    {
        bool matched;
        int ruleIndex = -1;
        string ruleId;
        TcpState prevState;
        TcpState nextState;
        ushort actionsMask;
        uint matchCount;
        uint candidateCount;
        bool dropSegment;
        bool closeSocket;
        bool hasSegmentOut;
        ulong outQueueDeadline;
        SoftError routeError = SoftError.none;

        // Receive-path outcome flags populated by deliver_in_1 / 2 / 3 / RST.
        bool spawnedChild;
        bool pawsDropped;
        bool ackAdvanced;
        uint prevSndUna;
        uint newSndUna;
        bool finReassembled;
        bool dataAccepted;
        uint dataTrimOffset;
        uint dataTrimLen;
        bool dataOutOfOrder;
        bool timeWaitRefresh;
        bool timeWaitReuse;
    }

    /// Action chosen by RFC 5961 / RFC 1337 flat RST evaluation.
    enum FlatRstAction : ubyte
    {
        drop,
        reset,
        challengeAck,
    }

    /// Compile-time synthesis report for the flat CTFE lowerer.
    struct FlatSynthReport
    {
        uint targetRules;
        uint loweredRules;
        uint loweringErrors;
        uint coveredCells;
        uint unresolvedConflicts;
        bool sourceOrderPreserved;
        bool compilerVerified;
        bool passed;
        string firstError;
    }

    // ---------------------------------------------------------------------------
    // Pinned Netsem helper constants (TCP1_params.lem)
    // ---------------------------------------------------------------------------

    private enum uint FLAT_TCP_MAXRXTSHIFT = 12;
    private enum uint FLAT_TCP_SYNACKMAXRXTSHIFT = 3;
    private enum ulong FLAT_TCPTV_REXMTMAX = 64;
    private enum ulong FLAT_TCPTV_PERSMIN = 5;
    private enum ulong FLAT_TCPTV_PERSMAX = 60;
    private enum ulong FLAT_TCPTV_KEEPINTVL = 75;
    private enum ulong FLAT_TCPTV_KEEP_IDLE = 7200;
    private enum ulong FLAT_TCPTV_2MSL = 60;

    private enum uint[12] FLAT_SYN_BACKOFFS = [
            1, 1, 1, 1, 1, 2, 4, 8, 16, 32, 64, 64
        ];
    private enum uint[12] FLAT_BSD_BACKOFFS = [
            1, 2, 4, 8, 16, 32, 64, 64, 64, 64, 64, 64
        ];

    // ---------------------------------------------------------------------------
    // Pure flat protocol helpers (shared by generated rules and Stage 2/3)
    // ---------------------------------------------------------------------------

    /// Initializes a caller-owned `FlatSocketState` with pinned `initial_cb`.
    FlatSocketState flatInitSocketState(TargetArch arch = TargetArch.bsd, uint tickScale = 1) pure @nogc nothrow
    {
        FlatSocketState s;
        s.st = TcpState.CLOSED;
        s.cb = initialTcpCb();
        s.arch = arch;
        s.tickScale = tickScale == 0 ? 1 : tickScale;
        if (s.tickScale > 1)
        {
            s.cb.t_rttinf.t_srtt = 3 * s.tickScale;
            s.cb.t_rttinf.t_rttmin = s.tickScale;
        }
        return s;
    }

    /// True when `ip` is limited broadcast or IPv4 multicast (224.0.0.0/4).
    bool flatIsBroadOrMulticast(uint ip) pure @nogc nothrow
    {
        if (ip == 0xFFFF_FFFFu)
            return true;
        immutable uint hi = ip >> 24;
        return hi >= 224u && hi <= 239u;
    }

    /// True when `ip` belongs to a configured local interface or socket address.
    bool flatIsLocalIp(ref const(FlatSocketState) sock, uint ip) pure @nogc nothrow
    {
        if (sock.hasLocalIf && sock.localIfIp == ip)
            return true;
        if (sock.hasLocalIp && sock.localIp == ip)
            return true;
        return false;
    }

    /// True when `ip` shares the masked subnet with the local interface.
    bool flatIsLocalnet(ref const(FlatSocketState) sock, uint ip) pure @nogc nothrow
    {
        if (!sock.hasLocalIf)
            return false;
        return (ip & sock.localNetmask) == (sock.localIfIp & sock.localNetmask);
    }

    /// True when `ip` is in 127.0.0.0/8 or on the local interface subnet.
    bool flatIsInLocal(ref const(FlatSocketState) sock, uint ip) pure @nogc nothrow
    {
        if ((ip >> 24) == 127u)
            return true;
        return flatIsLocalnet(sock, ip);
    }

    /// Computes `slow_timer` / `kern_timer` deadline in the configured time mode.
    ulong flatSlowTimer(ref const(FlatSocketState) sock, ulong dur) pure @nogc nothrow
    {
        immutable ulong scaled = dur * (sock.tickScale == 0 ? 1 : sock.tickScale);
        return sock.relativeSlowTimer ? (sock.nowTicks + scaled) : scaled;
    }

    /// Computes backed-off RTO from `RttInf` (TCP1_auxFns.lem 670).
    /// Flat mirror of `computed_rto` (TCP1_auxFns.lem). The mirror keeps
    /// the pinned rule exactly: max(t_rttmin, t_srtt + 4 * t_rttvar) times
    /// the backoff entry. Model divergence note (ticket 8da92f8137): the
    /// platform timer path (netkraft.net.tcp.tcb.computedRto) replaces the
    /// unmeasured RTOBASE seed with the RFC 6298 2.3 initial RTO of 1 s
    /// while tf_srtt_valid is false. The Lem model encodes the unmeasured
    /// case as the initial_cb seed instead, so a model run arms an
    /// unmeasured retransmit at the 3 s seed; measured-sample behavior is
    /// identical on both sides. Divergence extended by ticket
    /// b74518d85d: the platform also switches an unmeasured RexmtSyn to
    /// the exponential table, as RFC 6298 5.5 requires on the 1 s base.
    /// The model keeps the pinned fixed SYN list on its 3 s seed, so the
    /// unmeasured SYN arming stays a documented platform-only deviation.
    ulong flatComputedRto(const uint[12] backoffs, uint shift, ref const(RttInf) ri) pure @nogc nothrow
    {
        ulong base = cast(ulong) ri.t_srtt + 4UL * cast(ulong) ri.t_rttvar;
        if (base < ri.t_rttmin)
            base = ri.t_rttmin;
        immutable uint mult = shift < 12u ? backoffs[shift] : 0u;
        return base * mult;
    }

    /// Computes idle-detection RTO estimate (`computed_rxtcur`, TCP1_auxFns.lem 676).
    ulong flatComputedRxtcur(ref const(RttInf) ri, TargetArch arch, uint tickScale = 1) pure @nogc nothrow
    {
        const uint[12] backoffs = ri.t_wassyn ? FLAT_SYN_BACKOFFS : FLAT_BSD_BACKOFFS;
        immutable ulong scale = tickScale == 0 ? 1 : tickScale;
        ulong rto = flatComputedRto(backoffs, ri.t_lastshift, ri);
        immutable ulong rmax = FLAT_TCPTV_REXMTMAX * scale;
        if (rto > rmax)
            rto = rmax;
        return rto > ri.t_rttmin ? rto : ri.t_rttmin;
    }

    /// Programs `Rexmt` or `RexmtSyn` backoff timer (`start_tt_rexmt_gen`, TCP1_auxFns.lem 705).
    RexmtTimer flatStartRexmtTimer(RexmtMode mode, TargetArch arch, uint shift,
            bool wantmin, ref const(RttInf) ri, ulong nowTicks, uint tickScale = 1) pure @nogc nothrow
    {
        const uint[12] backoffs = mode == RexmtMode.RexmtSyn ? FLAT_SYN_BACKOFFS : FLAT_BSD_BACKOFFS;
        immutable ulong scale = tickScale == 0 ? 1 : tickScale;
        ulong minFloor = ri.t_rttmin;
        if (wantmin && ri.t_lastrtt > minFloor)
            minFloor = ri.t_lastrtt;
        ulong rto = flatComputedRto(backoffs, shift, ri);
        immutable ulong rmax = FLAT_TCPTV_REXMTMAX * scale;
        if (rto > rmax)
            rto = rmax;
        immutable ulong rxtcur = minFloor > rto ? minFloor : rto;
        RexmtTimer tt;
        tt.arm(mode, cast(ubyte) shift, nowTicks + rxtcur);
        return tt;
    }

    /// Programs `Persist` timer (`start_tt_persist`, TCP1_auxFns.lem 725).
    RexmtTimer flatStartPersistTimer(TargetArch arch, uint shift,
            ref const(RttInf) ri, ulong nowTicks, uint tickScale = 1) pure @nogc nothrow
    {
        immutable ulong scale = tickScale == 0 ? 1 : tickScale;
        ulong cur = flatComputedRto(FLAT_BSD_BACKOFFS, shift, ri);
        immutable ulong pmax = FLAT_TCPTV_PERSMAX * scale;
        immutable ulong pmin = FLAT_TCPTV_PERSMIN * scale;
        if (cur > pmax)
            cur = pmax;
        if (cur < pmin)
            cur = pmin;
        RexmtTimer tt;
        tt.arm(RexmtMode.Persist, cast(ubyte) shift, nowTicks + cur);
        return tt;
    }

    /// Clears all six TCP timers on control-block teardown.
    void flatClearTimers(ref TcpCb cb) pure @nogc nothrow
    {
        cb.tt_rexmt.clear();
        cb.tt_keep.clear();
        cb.tt_2msl.clear();
        cb.tt_delack.clear();
        cb.tt_conn_est.clear();
        cb.tt_fin_wait_2.clear();
    }

    /// Arms `tt_delack` on a socket.
    void flatArmDelack(ref FlatSocketState sock) pure @nogc nothrow
    {
        sock.cb.tt_delack.arm(flatSlowTimer(sock, 0));
    }

    /// Arms `tt_keep` at `TCPTV_KEEP_IDLE`.
    void flatArmKeepIdle(ref FlatSocketState sock) pure @nogc nothrow
    {
        sock.cb.tt_keep.arm(flatSlowTimer(sock, FLAT_TCPTV_KEEP_IDLE));
    }

    /// Arms `tt_2msl` at `2 * TCPTV_MSL`.
    void flatArm2Msl(ref FlatSocketState sock) pure @nogc nothrow
    {
        sock.cb.tt_2msl.arm(flatSlowTimer(sock, FLAT_TCPTV_2MSL));
    }

    /// RFC 793 `SEG_OK` acceptance check using `SeqForeign`.
    bool flatRecvAcceptable(ref const(TcpCb) cb, SeqForeign seq, uint len) pure @nogc nothrow
    {
        return recvAcceptable(cb.rcv_nxt, cb.rcv_wnd, seq, len);
    }

    /// Updates `snd_wnd`, `snd_wl1`, and `snd_wl2` when an ACK advances window state.
    void flatUpdateSendWindow(ref TcpCb cb, SeqForeign segSeq, SeqLocal segAck, uint segWin) pure @nogc nothrow
    {
        immutable uint scaledWin = segWin << cb.snd_scale;
        if (cb.snd_wl1.lt(segSeq) || (cb.snd_wl1 == segSeq
                && (cb.snd_wl2.lt(segAck) || (cb.snd_wl2 == segAck && scaledWin > cb.snd_wnd))))
        {
            cb.snd_wnd = scaledWin;
            cb.snd_wl1 = segSeq;
            cb.snd_wl2 = segAck;
        }
    }

    /// Advances `rcv_nxt` and reduces advertised `rcv_wnd` safely.
    void flatAdvanceRcvNxt(ref TcpCb cb, uint len) pure @nogc nothrow
    {
        cb.rcv_nxt = cb.rcv_nxt.add(len);
        cb.rcv_wnd = cb.rcv_wnd > len ? (cb.rcv_wnd - len) : 0;
    }

    /// Closes a socket (`tcp_close`, TCP1_auxFns.lem).
    FlatSocketState flatTcpClose(ref const(FlatSocketState) sock, ref FlatTransitionResult res) pure @nogc nothrow
    {
        FlatSocketState outSock = sock;
        immutable bool bsd = sock.arch == TargetArch.bsd;
        outSock.st = TcpState.CLOSED;
        outSock.cb = initialTcpCb();
        if (sock.tickScale > 1)
        {
            outSock.cb.t_rttinf.t_srtt = 3 * sock.tickScale;
            outSock.cb.t_rttinf.t_rttmin = sock.tickScale;
        }
        outSock.cb.bsd_cantconnect = bsd;
        outSock.sndq = null;
        outSock.sndq2 = null;
        outSock.cantrcvmore = true;
        outSock.cantsndmore = true;
        if (bsd)
        {
            outSock.hasLocalIp = false;
            outSock.localIp = 0;
            outSock.hasLocalPort = false;
            outSock.localPort = 0;
        }
        res.closeSocket = true;
        return outSock;
    }

    /// Drops a connection and optionally emits RST (`tcp_drop_and_close`, TCP1_auxFns.lem 2267).
    void flatTcpDropAndClose(ref const(FlatSocketState) sock, bool hasErr, SoftError err,
            out FlatSocketState sockOut, out FlatSegmentOut segOut,
            out bool hasSegOut, ref FlatTransitionResult res) pure @nogc nothrow
    {
        segOut = FlatSegmentOut.init;
        hasSegOut = false;

        if (sock.st != TcpState.CLOSED && sock.st != TcpState.LISTEN && sock.st != TcpState
                .SYN_SENT)
        {
            segOut.localIp = sock.localIp;
            segOut.peerIp = sock.peerIp;
            segOut.localPort = sock.localPort;
            segOut.peerPort = sock.peerPort;
            segOut.seq = sock.cb.snd_nxt.raw;
            segOut.ack = sock.cb.rcv_nxt.raw;
            segOut.flags = TCP_RST | TCP_ACK;
            segOut.win = 0;
            hasSegOut = true;
        }

        FlatSocketState errSock = sock;
        if (hasErr && err == SoftError.ETIMEDOUT)
            errSock.error = sock.cb.t_softerror != SoftError.none
                ? sock.cb.t_softerror : SoftError.ETIMEDOUT;
        else if (hasErr && err != SoftError.none)
            errSock.error = err;

        sockOut = flatTcpClose(errSock, res);
    }

    /// Reverts the four `f0` send-window fields on output failure (`rollback_tcp_output`, TCP1_auxFns.lem 1978).
    void flatRollbackF0(ref TcpCb cb, ref const(TcpCb) cb0) pure @nogc nothrow
    {
        cb.snd_nxt = cb0.snd_nxt;
        cb.tt_delack = cb0.tt_delack;
        cb.last_ack_sent = cb0.last_ack_sent;
        cb.rcv_adv = cb0.rcv_adv;
    }

    /// Evaluates routing and loopback checks for an outbound segment (`test_outroute`, `loopback_on_wire`).
    private bool flatRouteAndLoopbackOk(ref const(FlatSocketState) sock, out SoftError routeErr) pure @nogc nothrow
    {
        routeErr = SoftError.none;
        if (!sock.hasPeerIp)
            return true;
        if (!sock.hasRoute)
        {
            // EHOSTUNREACH / ENETUNREACH map to non-none soft error when rcvdsyn is set.
            routeErr = SoftError.EADDRNOTAVAIL;
            return false;
        }
        if (!sock.ifUp)
        {
            routeErr = SoftError.ENOBUFS;
            return false;
        }
        if (sock.hasLocalIp && (sock.localIp >> 24) == 127u && !flatIsInLocal(sock, sock.peerIp))
        {
            if (sock.arch != TargetArch.bsd)
                return false;
            routeErr = SoftError.EADDRNOTAVAIL;
            return false;
        }
        return true;
    }

    /// Routes and commits/rolls back socket state (`enqueue_or_fail_sock`, TCP1_auxFns.lem 2074).
    void flatEnqueueOrFailSock(bool rcvdsyn, ref const(FlatSocketState) sock0, ref const(FlatSocketState) sockIn,
            ref const(FlatSegmentOut) segOut, bool hasSegIn,
            out FlatSocketState sockOut, out bool enqueued) pure @nogc nothrow
    {
        sockOut = sockIn;
        enqueued = false;
        if (!hasSegIn)
        {
            sockOut.cb = sock0.cb;
            return;
        }
        SoftError rerr;
        if (!flatRouteAndLoopbackOk(sockIn, rerr))
        {
            flatRollbackF0(sockOut.cb, sock0.cb);
            if (rcvdsyn && sockIn.hasRoute && sockIn.ifUp)
            {
                // Loopback-on-wire EADDRNOTAVAIL sets no t_softerror on BSD.
            }
            else if (rcvdsyn && rerr != SoftError.none)
                sockOut.cb.t_softerror = rerr;
            return;
        }
        enqueued = true;
    }

    /// Routes and commits/rolls back `TcpCb` (`enqueue_or_fail`, TCP1_auxFns.lem).
    void flatEnqueueOrFailCb(bool rcvdsyn, ref const(FlatSocketState) sockCtx,
            ref const(TcpCb) cb0, ref const(TcpCb) cbIn, ref const(FlatSegmentOut) segOut,
            bool hasSegIn, out TcpCb cbOut, out bool enqueued) pure @nogc nothrow
    {
        cbOut = cbIn;
        enqueued = false;
        if (!hasSegIn)
        {
            cbOut = cb0;
            return;
        }
        SoftError rerr;
        if (!flatRouteAndLoopbackOk(sockCtx, rerr))
        {
            flatRollbackF0(cbOut, cb0);
            if (rcvdsyn && sockCtx.hasRoute && sockCtx.ifUp)
            {
                // Loopback-on-wire EADDRNOTAVAIL sets no t_softerror on BSD.
            }
            else if (rcvdsyn && rerr != SoftError.none)
                cbOut.t_softerror = rerr;
            return;
        }
        enqueued = true;
    }

    /// Copies `takeN` bytes from split send ring `(sndq, sndq2)` starting at `dropN`.
    private void copySplitPayload(const(ubyte)[] q1, const(ubyte)[] q2,
            size_t dropN, size_t takeN, ref ubyte[FLAT_MAX_PAYLOAD] dst) pure @nogc nothrow
    {
        if (takeN == 0)
            return;
        size_t copied = 0;
        if (dropN < q1.length)
        {
            immutable size_t avail1 = q1.length - dropN;
            immutable size_t n1 = takeN < avail1 ? takeN : avail1;
            dst[0 .. n1] = q1[dropN .. dropN + n1];
            copied = n1;
            dropN = 0;
        }
        else
        {
            dropN -= q1.length;
        }
        if (copied < takeN && dropN < q2.length)
        {
            immutable size_t rem = takeN - copied;
            immutable size_t avail2 = q2.length - dropN;
            immutable size_t n2 = rem < avail2 ? rem : avail2;
            dst[copied .. copied + n2] = q2[dropN .. dropN + n2];
        }
    }

    /// Flat BSD output function (`tcp_output_really`, TCP1_auxFns.lem 1718).
    bool flatTcpOutputReally(ref const(FlatSocketState) sock, bool probe, ulong tsVal,
            out FlatSocketState sockOut, out FlatSegmentOut segOut, out bool hasSegOut) pure @nogc nothrow
    {
        sockOut = sock;
        segOut = FlatSegmentOut.init;
        hasSegOut = false;

        if (!sock.hasLocalIp || !sock.hasPeerIp || !sock.hasLocalPort || !sock.hasPeerPort)
            return false;
        if (sock.cb.t_maxseg == 0 || sock.rcvBuf < sock.rcvqLen)
            return false;

        // Idle slow-start reset (TCP1_auxFns.lem 1729-1737).
        uint cwnd = sock.cb.snd_cwnd;
        if (sock.cb.snd_max == sock.cb.snd_una)
        {
            immutable ulong rxtcur = flatComputedRxtcur(sock.cb.t_rttinf, sock.arch, sock.tickScale);
            if (sock.cb.t_idletime >= rxtcur)
            {
                immutable uint flt = flatIsLocalnet(sock, sock.peerIp) ? 4u : 1u;
                cwnd = sock.cb.t_maxseg * flt;
            }
        }

        // Unused send window (TCP1_auxFns.lem 1739-1742).
        immutable uint win0 = sock.cb.snd_wnd < cwnd ? sock.cb.snd_wnd : cwnd;
        immutable long win = (probe && win0 == 0) ? 1L : cast(long) win0;
        immutable uint flight = sock.cb.snd_una.forward(sock.cb.snd_nxt);
        immutable long sndWndUnused = win - cast(long) flight;

        // FIN decision and payload selection (TCP1_auxFns.lem 1744-1755).
        immutable bool finReq = sock.cantsndmore
            && sock.st != TcpState.FIN_WAIT_2 && sock.st != TcpState.TIME_WAIT;
        immutable size_t sndqLen = sock.sndq.length + sock.sndq2.length;
        immutable SeqLocal lastSeq = sock.cb.snd_una.add(cast(uint) sndqLen);
        immutable size_t dropN = flight < sndqLen ? flight : sndqLen;
        immutable size_t avail = sndqLen - dropN;
        size_t takeN = sndWndUnused <= 0 ? 0 : (sndWndUnused < cast(long) sock.cb.t_maxseg
                ? cast(size_t) sndWndUnused : cast(size_t) sock.cb.t_maxseg);
        if (takeN > avail)
            takeN = avail;
        if (takeN > FLAT_MAX_PAYLOAD)
            takeN = FLAT_MAX_PAYLOAD;

        copySplitPayload(sock.sndq, sock.sndq2, dropN, takeN, segOut.data);
        segOut.dataLen = takeN;

        immutable SeqLocal afterData = sock.cb.snd_nxt.add(cast(uint) takeN);
        immutable bool finSet = finReq && afterData.geq(lastSeq);

        // Retransmit FIN sequence when queue is exhausted past a live FIN.
        SeqLocal sndNxtPrime = sock.cb.snd_nxt;
        if (finSet && ((afterData == lastSeq.add(1)
                && sock.cb.snd_una != sock.cb.iss) || sock.cb.iss.forward(sock.cb.snd_nxt) == 2u))
            sndNxtPrime = sock.cb.snd_nxt.add(0xFFFF_FFFFu);

        immutable bool pshSet = takeN > 0 && afterData == lastSeq;

        // Urgent pointer (TCP1_auxFns.lem 1773-1785).
        bool urgSet = false;
        ushort urp16 = 0;
        if (sock.hasSndUrp)
        {
            immutable uint urpDiff = sock.cb.snd_nxt.add(1)
                .forward(sock.cb.snd_una.add(sock.sndurp));
            immutable int urpN = cast(int) urpDiff;
            if (urpN >= 1)
            {
                urgSet = true;
                urp16 = urpN < 65_536 ? cast(ushort) urpN : cast(ushort) 65_535;
            }
        }

        // Receive-window advertisement (TCP1_auxFns.lem 1786-1804).
        immutable uint ahead = sock.cb.rcv_nxt.leq(sock.cb.rcv_adv)
            ? sock.cb.rcv_nxt.forward(sock.cb.rcv_adv) : 0u;
        immutable uint freeSpace = sock.rcvBuf - sock.rcvqLen;
        immutable uint rcvWnd2 = ahead > freeSpace ? ahead : freeSpace;
        immutable uint avoid = (rcvWnd2 < sock.rcvBuf / 4u && rcvWnd2 < sock.cb.t_maxseg) ? 0u
            : rcvWnd2;
        immutable ulong maxAdv = sock.cb.rcv_scale < 16
            ? (cast(ulong) TCP_MAXWIN << sock.cb.rcv_scale) : 0UL;
        immutable ulong scaled = avoid < maxAdv ? avoid : maxAdv;
        immutable ulong rcvWnd1 = ahead > scaled ? ahead : scaled;
        immutable ulong adv = sock.cb.rcv_scale < 16 ? (rcvWnd1 >> sock.cb.rcv_scale) : 0UL;
        if (adv > 0xFFFFUL)
            return false;

        // Timestamp option (TCP1_auxFns.lem 1793-1799).
        immutable bool bsd = sock.arch == TargetArch.bsd;
        immutable bool wantTs = (bsd && sock.st == TcpState.SYN_SENT) ? sock.cb.tf_req_tstmp
            : sock.cb.tf_doing_tstmp;

        // Segment header fields.
        segOut.localIp = sock.localIp;
        segOut.peerIp = sock.peerIp;
        segOut.localPort = sock.localPort;
        segOut.peerPort = sock.peerPort;
        segOut.seq = sndNxtPrime.raw;
        segOut.ack = sock.cb.rcv_nxt.raw;
        ubyte fl = 0;
        if (!(bsd && finSet && sock.st == TcpState.SYN_SENT))
            fl |= TCP_ACK;
        if (urgSet)
            fl |= TCP_URG;
        if (pshSet)
            fl |= TCP_PSH;
        if (finSet)
            fl |= TCP_FIN;
        segOut.flags = fl;
        segOut.win = cast(ushort) adv;
        segOut.urp = urp16;
        if (wantTs)
        {
            segOut.hasTs = true;
            segOut.tsVal = cast(uint) tsVal;
            segOut.tsEcr = sock.cb.ts_recent.open_ ? cast(uint) sock.cb.ts_recent.openedAt : 0u;
        }

        // State transition on first FIN (TCP1_auxFns.lem 1830-1843).
        if (finSet)
        {
            if (sock.st == TcpState.ESTABLISHED)
                sockOut.st = TcpState.FIN_WAIT_1;
            else if (sock.st == TcpState.CLOSE_WAIT)
                sockOut.st = TcpState.LAST_ACK;
        }

        // Post-output bookkeeping (TCP1_auxFns.lem 1845-1895).
        immutable SeqLocal sndNxt2 = sndNxtPrime.add(cast(uint) takeN + (finSet ? 1u : 0u));
        immutable SeqLocal sndMaxP = sndNxt2.gt(sock.cb.snd_max) ? sndNxt2 : sock.cb.snd_max;

        immutable bool modeNone = !sock.cb.tt_rexmt.armed;
        immutable bool modePersist = sock.cb.tt_rexmt.armed
            && sock.cb.tt_rexmt.mode == RexmtMode.Persist;
        if ((modeNone || (modePersist && !probe)) && sndNxt2.gt(sock.cb.snd_una))
        {
            sockOut.cb.tt_rexmt = flatStartRexmtTimer(RexmtMode.Rexmt,
                    sock.arch, 0, false, sock.cb.t_rttinf, tsVal, sock.tickScale);
        }
        else if ((probe || sock.hasSndUrp) && win0 != 0 && modePersist)
        {
            sockOut.cb.tt_rexmt.clear();
        }

        if (!sock.cb.t_rttseg.present && (takeN > 0 || finSet)
                && sndNxt2.gt(sock.cb.snd_max) && !probe)
        {
            sockOut.cb.t_rttseg.present = true;
            sockOut.cb.t_rttseg.tick = cast(uint) tsVal;
            sockOut.cb.t_rttseg.seq = sndNxtPrime;
        }

        sockOut.cb.snd_cwnd = cwnd;
        sockOut.cb.rcv_wnd = cast(uint) rcvWnd1;
        sockOut.cb.tf_rxwin0sent = (rcvWnd1 == 0);
        sockOut.cb.tf_shouldacknow = false;
        sockOut.cb.snd_max = sndMaxP;
        sockOut.cb.snd_nxt = sndNxt2;
        sockOut.cb.tt_delack.clear();
        sockOut.cb.last_ack_sent = sock.cb.rcv_nxt;
        sockOut.cb.rcv_adv = sock.cb.rcv_nxt.add(cast(uint) rcvWnd1);

        hasSegOut = true;
        return true;
    }

    /// Stage-2 output helper: computes and routes one segment directly on `FlatSocketState`.
    bool flatOutputSegment(ref FlatSocketState sock, bool probe, out FlatSegmentOut segOut) pure @nogc nothrow
    {
        FlatSocketState sock1;
        bool hasSeg = false;
        if (!flatTcpOutputReally(sock, probe, sock.nowTicks, sock1, segOut, hasSeg))
            return false;
        FlatSocketState sock2;
        bool enqueued = false;
        immutable bool rcvdsyn = (sock1.st == TcpState.CLOSED
                || sock1.st == TcpState.LISTEN || sock1.st == TcpState.SYN_SENT);
        flatEnqueueOrFailSock(rcvdsyn, sock, sock1, segOut, hasSeg, sock2, enqueued);
        sock = sock2;
        return enqueued;
    }

    /// Builds a keep-alive probe segment (`timer_tt_keep_1`, TCP1_hostLTS.lem 17163).
    bool flatBuildKeepProbe(ref const(FlatSocketState) sock, out FlatSegmentOut segOut) pure @nogc nothrow
    {
        segOut = FlatSegmentOut.init;
        if (!sock.hasLocalIp || !sock.hasPeerIp || !sock.hasLocalPort || !sock.hasPeerPort)
            return false;
        if (sock.cb.rcv_scale >= 32)
            return false;
        immutable uint winVal = sock.cb.rcv_wnd >> sock.cb.rcv_scale;
        if (winVal > 0xFFFFu)
            return false;
        segOut.localIp = sock.localIp;
        segOut.peerIp = sock.peerIp;
        segOut.localPort = sock.localPort;
        segOut.peerPort = sock.peerPort;
        segOut.seq = sock.cb.snd_una.add(0xFFFF_FFFFu).raw;
        segOut.ack = sock.cb.rcv_nxt.raw;
        segOut.flags = TCP_ACK;
        segOut.win = cast(ushort) winVal;
        if (sock.cb.tf_doing_tstmp)
        {
            segOut.hasTs = true;
            segOut.tsVal = cast(uint) sock.nowTicks;
            segOut.tsEcr = sock.cb.ts_recent.open_ ? cast(uint) sock.cb.ts_recent.openedAt : 0u;
        }
        return true;
    }

    /// Builds a SYN segment (`make_syn_segment`, TCP1_auxFns.lem 1281).
    bool flatBuildSynSegment(ref const(TcpCb) cb, ref const(FlatSocketState) sock,
            out FlatSegmentOut segOut) pure @nogc nothrow
    {
        segOut = FlatSegmentOut.init;
        if (!sock.hasLocalIp || !sock.hasPeerIp || !sock.hasLocalPort || !sock.hasPeerPort)
            return false;
        if (cb.rcv_wnd > 0xFFFFu)
            return false;
        if (cb.request_r_scale.present && cb.request_r_scale.value > TCP_MAXWINSCALE)
            return false;
        if (cb.t_advmss.present && cb.t_advmss.value > 0xFFFFu)
            return false;

        segOut.localIp = sock.localIp;
        segOut.peerIp = sock.peerIp;
        segOut.localPort = sock.localPort;
        segOut.peerPort = sock.peerPort;
        segOut.seq = cb.iss.raw;
        segOut.ack = 0;
        segOut.flags = TCP_SYN;
        segOut.win = cast(ushort) cb.rcv_wnd;
        segOut.hasWs = cb.request_r_scale.present;
        segOut.ws = cb.request_r_scale.present ? cast(ubyte) cb.request_r_scale.value : 0;
        segOut.hasMss = cb.t_advmss.present;
        segOut.mss = cb.t_advmss.present ? cast(ushort) cb.t_advmss.value : 0;
        if (cb.tf_req_tstmp)
        {
            segOut.hasTs = true;
            segOut.tsVal = cast(uint) sock.nowTicks;
            segOut.tsEcr = cb.ts_recent.open_ ? cast(uint) cb.ts_recent.openedAt : 0u;
        }
        return true;
    }

    /// Builds a SYN,ACK segment (`make_syn_ack_segment`, TCP1_auxFns.lem 1331).
    bool flatBuildSynAckSegment(ref const(TcpCb) cb,
            ref const(FlatSocketState) sock, out FlatSegmentOut segOut) pure @nogc nothrow
    {
        segOut = FlatSegmentOut.init;
        if (!sock.hasLocalIp || !sock.hasPeerIp || !sock.hasLocalPort || !sock.hasPeerPort)
            return false;
        if (cb.rcv_wnd > 0xFFFFu)
            return false;
        if (cb.t_advmss.present && cb.t_advmss.value > 0xFFFFu)
            return false;

        segOut.localIp = sock.localIp;
        segOut.peerIp = sock.peerIp;
        segOut.localPort = sock.localPort;
        segOut.peerPort = sock.peerPort;
        segOut.seq = cb.iss.raw;
        segOut.ack = cb.rcv_nxt.raw;
        segOut.flags = TCP_SYN | TCP_ACK;
        segOut.win = cast(ushort) cb.rcv_wnd;
        segOut.hasWs = cb.tf_doing_ws;
        segOut.ws = cb.tf_doing_ws ? cb.rcv_scale : 0;
        segOut.hasMss = cb.t_advmss.present;
        segOut.mss = cb.t_advmss.present ? cast(ushort) cb.t_advmss.value : 0;
        if (cb.tf_doing_tstmp)
        {
            segOut.hasTs = true;
            segOut.tsVal = cast(uint) sock.nowTicks;
            segOut.tsEcr = cb.ts_recent.open_ ? cast(uint) sock.ts_recent_val : 0u;
        }
        return true;
    }

    /// Helper property to read timestamp echo value safely.
    private uint ts_recent_val(ref const(FlatSocketState) sock) pure @nogc nothrow
    {
        return sock.cb.ts_recent.open_ ? cast(uint) sock.cb.ts_recent.openedAt : 0u;
    }

    /// Builds a BSD LISTEN phantom segment (`bsd_make_phantom_segment`, TCP1_auxFns.lem 1427).
    bool flatBuildBsdPhantomSegment(ref const(TcpCb) cb,
            ref const(FlatSocketState) sock, out FlatSegmentOut segOut) pure @nogc nothrow
    {
        segOut = FlatSegmentOut.init;
        if (!sock.hasLocalIp || !sock.hasPeerIp || !sock.hasLocalPort || !sock.hasPeerPort)
            return false;
        if (cb.rcv_scale >= 32)
            return false;
        immutable uint winVal = cb.rcv_wnd >> cb.rcv_scale;
        if (winVal > 0xFFFFu)
            return false;

        immutable bool fin = sock.cantsndmore && cb.snd_una.lt(cb.snd_max.add(0xFFFF_FFFFu));
        segOut.localIp = sock.localIp;
        segOut.peerIp = sock.peerIp;
        segOut.localPort = sock.localPort;
        segOut.peerPort = sock.peerPort;
        segOut.seq = fin ? cb.snd_una.raw : cb.snd_max.raw;
        segOut.ack = cb.rcv_nxt.raw;
        segOut.flags = fin ? TCP_FIN : 0;
        segOut.win = cast(ushort) winVal;
        if (cb.tf_doing_tstmp)
        {
            segOut.hasTs = true;
            segOut.tsVal = cast(uint) sock.nowTicks;
            segOut.tsEcr = cb.ts_recent.open_ ? cast(uint) cb.ts_recent.openedAt : 0u;
        }
        return true;
    }

    /// Updates `RttInf` for one measured RTT tick count (`update_rtt`, TCP1_auxFns.lem 760).
    private void flatUpdateRtt(ref RttInf ri, uint rtt) pure @nogc nothrow
    {
        if (!ri.tf_srtt_valid)
        {
            ri.t_srtt = rtt;
            ri.t_rttvar = rtt / 2;
        }
        ri.t_rttupdated++;
        ri.tf_srtt_valid = true;
        ri.t_lastrtt = rtt;
        ri.t_lastshift = 0;
        ri.t_wassyn = false;
    }

    /// Builds an empty pure-ACK control segment from `cb`.
    private void flatBuildAckSegment(ref const(FlatSocketState) sock,
            ref const(TcpCb) cb, ushort winOverride, bool useOverride, out FlatSegmentOut segOut) pure @nogc nothrow
    {
        segOut = FlatSegmentOut.init;
        immutable ulong scaleWin = useOverride ? winOverride : (cb.rcv_scale < 16
                ? (cb.rcv_wnd >> cb.rcv_scale) : 0UL);
        segOut.localIp = sock.localIp;
        segOut.peerIp = sock.peerIp;
        segOut.localPort = sock.localPort;
        segOut.peerPort = sock.peerPort;
        segOut.seq = cb.snd_nxt.raw;
        segOut.ack = cb.rcv_nxt.raw;
        segOut.flags = TCP_ACK;
        segOut.win = cast(ushort)(scaleWin > 0xFFFFUL ? 0xFFFFu : scaleWin);
        if (cb.tf_doing_tstmp)
        {
            segOut.hasTs = true;
            segOut.tsVal = cast(uint) sock.nowTicks;
            segOut.tsEcr = cb.ts_recent.open_ ? cast(uint) cb.ts_recent.openedAt : 0u;
        }
    }

    /// RFC 5961 section 4: per-connection challenge-ACK budget. One
    /// challenge ACK per connection per one-second window. Both
    /// challenge-ACK sites share this rule, so one stamp drives them.
    /// The budget stays per connection. A shared host counter would
    /// rebuild the CVE-2016-5696 side channel that blinds Linux. The
    /// window reset mirrors the ICMP echo budget shape: a backward
    /// stamp opens a new window. [Ticket b95ce8f8d8]
    bool flatAllowChallengeAck(ref ulong lastChallengeAckMs, ulong nowMs) pure @nogc nothrow
    {
        if (nowMs >= lastChallengeAckMs + 1000UL || nowMs < lastChallengeAckMs)
        {
            lastChallengeAckMs = nowMs;
            return true;
        }
        return false;
    }

    /// Evaluates an inbound RST segment using RFC 5961 section 3.2 and RFC 1337.
    /// Past the RFC 5961 section 4 budget, a challenge-ACK case sends
    /// nothing: the action drops and the reply shape stays unchanged.
    FlatRstAction flatEvalRst(ref FlatSocketState sock, ref const(FlatSegmentIn) segIn,
            out FlatSegmentOut segOut, ref FlatTransitionResult res) pure @nogc nothrow
    {
        segOut = FlatSegmentOut.init;
        if ((segIn.flags & TCP_RST) == 0)
            return FlatRstAction.drop;
        if (sock.st == TcpState.CLOSED || sock.st == TcpState.LISTEN || sock.st
                == TcpState.TIME_WAIT)
            return FlatRstAction.drop;

        immutable SeqForeign rstSeq = SeqForeign(segIn.seq);
        if (rstSeq == sock.cb.rcv_nxt)
        {
            immutable SoftError err = sock.st == TcpState.SYN_SENT
                ? SoftError.ECONNREFUSED : SoftError.ECONNRESET;
            sock = flatTcpClose(sock, res);
            sock.error = err;
            res.routeError = err;
            res.matched = true;
            res.nextState = TcpState.CLOSED;
            return FlatRstAction.reset;
        }
        if (sock.st != TcpState.SYN_SENT && flatRecvAcceptable(sock.cb, rstSeq, 1))
        {
            // RFC 5961 section 4: gate at the decision site so the
            // model view and the wire view stay identical. Past
            // budget, send nothing. [Ticket b95ce8f8d8]
            if (!flatAllowChallengeAck(sock.lastChallengeAckMs, sock.nowTicks))
                return FlatRstAction.drop;
            flatBuildAckSegment(sock, sock.cb, 0, false, segOut);
            res.hasSegmentOut = true;
            res.matched = true;
            res.nextState = sock.st;
            return FlatRstAction.challengeAck;
        }
        return FlatRstAction.drop;
    }

    /// Flat HOL4 `deliver_in_1` transition: passive open in LISTEN and SYN reuse in TIME_WAIT.
    bool flatDeliverIn1Step(ref FlatSocketState sock, ref const(FlatSegmentIn) segIn,
            ref FlatTransitionResult res, ref FlatSegmentOut segOut) pure @nogc nothrow
    {
        segOut = FlatSegmentOut.init;
        if (sock.st != TcpState.LISTEN && sock.st != TcpState.TIME_WAIT)
            return false;
        if ((segIn.flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) != TCP_SYN)
            return false;
        if (!segIn.hasSrcIp || !segIn.hasDstIp || !segIn.hasSrcPort || !segIn.hasDstPort)
            return false;
        if (!flatIsLocalIp(sock, segIn.dstIp))
            return false;
        if (flatIsBroadOrMulticast(segIn.dstIp) || flatIsBroadOrMulticast(segIn.srcIp))
            return false;
        if (segIn.dstIp == segIn.srcIp && segIn.dstPort == segIn.srcPort)
            return false;

        if (sock.st == TcpState.TIME_WAIT)
        {
            if (!sock.hasPeerIp || !sock.hasPeerPort || !sock.hasLocalPort)
                return false;
            if (sock.peerIp != segIn.srcIp || sock.peerPort != segIn.srcPort
                    || sock.localPort != segIn.dstPort)
                return false;
            if (sock.hasLocalIp && sock.localIp != 0 && sock.localIp != segIn.dstIp)
                return false;
            if (!SeqForeign(segIn.seq).gt(sock.cb.rcv_nxt))
                return false;
            if (sock.cb.ts_recent.open_ && segIn.hasTs)
            {
                uint tsRec = cast(uint) sock.cb.ts_recent.openedAt;
                bool tsOpen = true;
                ulong tsAt = sock.tsRecentAgeStart;
                if (!pawsAccept(tsRec, tsOpen, tsAt, true, segIn.tsVal,
                        sock.nowTicks, sock.pawsWindowTicks))
                {
                    res.pawsDropped = true;
                    return false;
                }
            }
            sock = flatTcpClose(sock, res);
            res.timeWaitReuse = true;
            return true;
        }

        // LISTEN passive open.
        if (sock.hasPeerIp || sock.hasPeerPort)
            return false;
        if (sock.hasLocalIp && sock.localIp != 0 && sock.localIp != segIn.dstIp)
            return false;
        if (sock.hasLocalPort && sock.localPort != segIn.dstPort)
            return false;
        if (sock.listenBacklogMax != 0 && sock.listenBacklog >= sock.listenBacklogMax)
            return false;

        FlatSocketState child = sock;
        child.st = TcpState.SYN_RECEIVED;
        child.hasLocalIp = true;
        child.localIp = segIn.dstIp;
        child.hasLocalPort = true;
        child.localPort = segIn.dstPort;
        child.hasPeerIp = true;
        child.peerIp = segIn.srcIp;
        child.hasPeerPort = true;
        child.peerPort = segIn.srcPort;
        child.hasFid = false;
        child.listenBacklog = 0;
        child.listenBacklogMax = 0;

        TcpCb cb = initialTcpCb();
        if (sock.tickScale > 1)
        {
            cb.t_rttinf.t_srtt = 3 * sock.tickScale;
            cb.t_rttinf.t_rttmin = sock.tickScale;
        }
        immutable uint rcvWnd = sock.rcvBuf > 65_535u ? 65_535u : sock.rcvBuf;
        cb.iss = SeqLocal(sock.nextIss);
        cb.irs = SeqForeign(segIn.seq);
        cb.rcv_nxt = SeqForeign(segIn.seq + 1);
        cb.rcv_up = cb.rcv_nxt;
        cb.rcv_wnd = rcvWnd;
        cb.rcv_adv = cb.rcv_nxt.add(rcvWnd);
        cb.last_ack_sent = cb.rcv_nxt;
        cb.snd_una = cb.iss;
        cb.snd_nxt = cb.iss.add(1);
        cb.snd_max = cb.iss.add(1);
        cb.snd_wnd = segIn.win;
        cb.t_maxseg = sock.cb.t_maxseg;
        cb.t_advmss = sock.cb.t_advmss;
        cb.tt_keep.arm(flatSlowTimer(sock, FLAT_TCPTV_KEEP_IDLE));
        cb.tt_rexmt = flatStartRexmtTimer(RexmtMode.RexmtSyn, sock.arch, 0,
                false, cb.t_rttinf, sock.nowTicks, sock.tickScale);
        if (segIn.hasTs)
        {
            cb.ts_recent.open(segIn.tsVal);
            child.tsRecentAgeStart = sock.nowTicks;
        }

        child.cb = cb;
        if (!flatBuildSynAckSegment(cb, child, segOut))
            return false;

        TcpCb cb0 = cb;
        cb0.snd_nxt = cb.iss;
        cb0.snd_max = cb.iss;
        cb0.last_ack_sent = SeqForeign(0);
        cb0.rcv_adv = SeqForeign(0);
        TcpCb cbOut;
        bool enqueued = false;
        flatEnqueueOrFailCb(true, child, cb0, cb, segOut, true, cbOut, enqueued);
        child.cb = cbOut;

        sock = child;
        res.spawnedChild = true;
        res.hasSegmentOut = enqueued;
        res.dropSegment = true;
        return true;
    }

    /// Flat HOL4 `deliver_in_2` transition: active-open completion and simultaneous open in SYN_SENT.
    bool flatDeliverIn2Step(ref FlatSocketState sock, ref const(FlatSegmentIn) segIn,
            ref FlatTransitionResult res, ref FlatSegmentOut segOut) pure @nogc nothrow
    {
        segOut = FlatSegmentOut.init;
        if (sock.st != TcpState.SYN_SENT)
            return false;
        if ((segIn.flags & TCP_SYN) == 0 || (segIn.flags & TCP_RST) != 0
                || (segIn.flags & TCP_FIN) != 0)
            return false;
        if (!segIn.hasSrcIp || !segIn.hasDstIp || !segIn.hasSrcPort || !segIn.hasDstPort)
            return false;
        if (!sock.hasLocalIp || !sock.hasPeerIp || !sock.hasLocalPort || !sock.hasPeerPort)
            return false;
        if (segIn.srcIp != sock.peerIp || segIn.srcPort != sock.peerPort
                || segIn.dstIp != sock.localIp || segIn.dstPort != sock.localPort)
            return false;
        if (!flatIsLocalIp(sock, segIn.dstIp)
                || flatIsBroadOrMulticast(segIn.dstIp) || flatIsBroadOrMulticast(segIn.srcIp))
            return false;

        immutable bool hasAck = (segIn.flags & TCP_ACK) != 0;
        if (hasAck)
        {
            if (!sock.cb.iss.lt(SeqLocal(segIn.ack)) || !SeqLocal(segIn.ack).leq(sock.cb.snd_max))
                return false;
        }

        uint tsRecentVal = cast(uint) sock.cb.ts_recent.openedAt;
        bool tsOpen = sock.cb.ts_recent.open_;
        ulong tsAt = sock.tsRecentAgeStart;
        if (segIn.hasTs)
        {
            if (!pawsAccept(tsRecentVal, tsOpen, tsAt, true, segIn.tsVal,
                    sock.nowTicks, sock.pawsWindowTicks))
            {
                res.pawsDropped = true;
                res.dropSegment = true;
                return true;
            }
            sock.cb.ts_recent.open(tsRecentVal);
            sock.tsRecentAgeStart = tsAt;
        }

        TcpCb cb0 = sock.cb;
        TcpCb cb = sock.cb;
        immutable uint rcvWnd = sock.rcvBuf > 65_535u ? 65_535u : sock.rcvBuf;
        cb.irs = SeqForeign(segIn.seq);
        cb.rcv_nxt = SeqForeign(segIn.seq + 1);
        cb.rcv_up = cb.rcv_nxt;
        cb.rcv_wnd = rcvWnd;
        cb.rcv_adv = cb.rcv_nxt.add(rcvWnd);
        cb.last_ack_sent = cb.rcv_nxt;
        cb.snd_wnd = cast(uint) segIn.win << cb.snd_scale;
        cb.snd_wl1 = cb.rcv_nxt;
        cb.t_idletime = 0;
        cb.tt_conn_est.clear();
        cb.tt_delack.clear();
        cb.tt_keep.arm(flatSlowTimer(sock, FLAT_TCPTV_KEEP_IDLE));

        if (hasAck)
        {
            res.ackAdvanced = true;
            res.prevSndUna = cb.snd_una.raw;
            res.newSndUna = segIn.ack;
            cb.snd_una = SeqLocal(segIn.ack);
            cb.snd_wl2 = SeqLocal(segIn.ack);

            if (segIn.hasTs)
            {
                immutable uint em = segIn.tsEcr - 1u;
                immutable uint rtt = cast(uint) SeqLocal(em).forward(
                        SeqLocal(cast(uint) sock.nowTicks));
                flatUpdateRtt(cb.t_rttinf, rtt);
                cb.t_rttseg.present = false;
                cb.t_softerror = SoftError.none;
            }
            else if (cb.t_rttseg.present && SeqLocal(segIn.ack).gt(cb.t_rttseg.seq))
            {
                immutable uint rtt = cast(uint) SeqLocal(cb.t_rttseg.tick).forward(
                        SeqLocal(cast(uint) sock.nowTicks));
                flatUpdateRtt(cb.t_rttinf, rtt);
                cb.t_rttseg.present = false;
                cb.t_softerror = SoftError.none;
            }

            if (SeqLocal(segIn.ack) == cb.snd_max)
                cb.tt_rexmt.clear();
            else if (cb.tt_rexmt.armed && cb.tt_rexmt.mode == RexmtMode.RexmtSyn)
                cb.tt_rexmt = flatStartRexmtTimer(RexmtMode.RexmtSyn, sock.arch,
                        0, true, cb.t_rttinf, sock.nowTicks, sock.tickScale);

            sock.st = TcpState.ESTABLISHED;
            flatBuildAckSegment(sock, cb, 0, false, segOut);
        }
        else
        {
            cb.tt_rexmt = flatStartRexmtTimer(RexmtMode.Rexmt, sock.arch, 0,
                    true, cb.t_rttinf, sock.nowTicks, sock.tickScale);
            sock.st = TcpState.SYN_RECEIVED;
            if (!flatBuildSynAckSegment(cb, sock, segOut))
                return false;
        }

        TcpCb cbOut;
        bool enqueued = false;
        flatEnqueueOrFailCb(true, sock, cb0, cb, segOut, true, cbOut, enqueued);
        sock.cb = cbOut;
        res.hasSegmentOut = enqueued;
        res.dropSegment = true;
        return true;
    }

    /// Flat HOL4 `deliver_in_3` transition across SYN_RECEIVED, ESTABLISHED, and close states.
    bool flatDeliverIn3Step(ref FlatSocketState sock, ref const(FlatSegmentIn) segIn,
            ref FlatTransitionResult res, ref FlatSegmentOut segOut) pure @nogc nothrow
    {
        segOut = FlatSegmentOut.init;
        if (sock.st == TcpState.CLOSED || sock.st == TcpState.LISTEN || sock.st == TcpState
                .SYN_SENT)
            return false;
        if ((segIn.flags & TCP_RST) != 0)
            return false;
        if (!segIn.hasSrcIp || !segIn.hasDstIp || !segIn.hasSrcPort || !segIn.hasDstPort)
            return false;
        if (!sock.hasLocalIp || !sock.hasPeerIp || !sock.hasLocalPort || !sock.hasPeerPort)
            return false;
        if (segIn.srcIp != sock.peerIp || segIn.srcPort != sock.peerPort
                || segIn.dstIp != sock.localIp || segIn.dstPort != sock.localPort)
            return false;

        immutable bool hasSyn = (segIn.flags & TCP_SYN) != 0;
        immutable bool hasAck = (segIn.flags & TCP_ACK) != 0;
        immutable bool hasFin = (segIn.flags & TCP_FIN) != 0;

        if (hasSyn && sock.st != TcpState.SYN_RECEIVED)
            return false;
        if (sock.st == TcpState.SYN_RECEIVED)
        {
            if (hasAck && (SeqLocal(segIn.ack).leq(sock.cb.snd_una)
                    || SeqLocal(segIn.ack).gt(sock.cb.snd_max)))
                return false;
            if (SeqForeign(segIn.seq).lt(sock.cb.irs))
                return false;
        }

        // 1. di3_topstuff: PAWS test + idle/keep-alive refresh + ts_recent update.
        if (segIn.hasTs)
        {
            uint tsRecentVal = cast(uint) sock.cb.ts_recent.openedAt;
            bool tsOpen = sock.cb.ts_recent.open_;
            ulong tsAt = sock.tsRecentAgeStart;
            if (!pawsAccept(tsRecentVal, tsOpen, tsAt, true, segIn.tsVal,
                    sock.nowTicks, sock.pawsWindowTicks))
            {
                res.pawsDropped = true;
                res.dropSegment = true;
                return true;
            }
            if (!sock.cb.ts_recent.open_ || SeqForeign(segIn.seq)
                    .leq(sock.cb.last_ack_sent) || sock.immediateAck)
            {
                sock.cb.ts_recent.open(tsRecentVal);
                sock.tsRecentAgeStart = tsAt;
            }
        }

        sock.cb.t_idletime = 0;
        sock.cb.tt_keep.arm(flatSlowTimer(sock, FLAT_TCPTV_KEEP_IDLE));

        // Special case in SYN_RECEIVED: peer retransmitted initial SYN (no ACK).
        if (sock.st == TcpState.SYN_RECEIVED && hasSyn && !hasAck)
        {
            if (!flatBuildSynAckSegment(sock.cb, sock, segOut))
                return false;
            res.hasSegmentOut = true;
            res.dropSegment = true;
            return true;
        }

        // 2. di3_ackstuff: advance snd_una and evaluate FIN acknowledgement.
        immutable size_t sndqTotal = sock.sndq.length + sock.sndq2.length;
        immutable bool wesentafin = sock.finSent
            || sock.cb.snd_max.gt(sock.cb.snd_una.add(cast(uint) sndqTotal));
        immutable bool ourfinisacked = wesentafin && hasAck
            && SeqLocal(segIn.ack).geq(sock.cb.snd_max);

        immutable SeqForeign segSeq0 = SeqForeign(segIn.seq);
        if (hasAck)
        {
            immutable SeqLocal segAck = SeqLocal(segIn.ack);
            if (segAck.gt(sock.cb.snd_una) && segAck.leq(sock.cb.snd_max))
            {
                res.ackAdvanced = true;
                res.prevSndUna = sock.cb.snd_una.raw;
                res.newSndUna = segIn.ack;
                sock.cb.t_dupacks = 0;
                sock.cb.snd_una = segAck;
                if (sock.cb.snd_nxt.lt(sock.cb.snd_una))
                    sock.cb.snd_nxt = sock.cb.snd_una;

                if (sock.cb.snd_una == sock.cb.snd_max)
                    sock.cb.tt_rexmt.clear();
                else if (sock.cb.tt_rexmt.armed && (sock.cb.tt_rexmt.mode == RexmtMode.Rexmt
                        || sock.cb.tt_rexmt.mode == RexmtMode.RexmtSyn))
                    sock.cb.tt_rexmt = flatStartRexmtTimer(sock.cb.tt_rexmt.mode,
                            sock.arch, sock.cb.tt_rexmt.shift, false,
                            sock.cb.t_rttinf, sock.nowTicks, sock.tickScale);

                if (sock.st == TcpState.LAST_ACK && ourfinisacked)
                {
                    sock = flatTcpClose(sock, res);
                    res.dropSegment = true;
                    return true;
                }
            }

            // Send window update: follow di3_datastuff rules and allow POSIX zero-window shrink.
            immutable uint scaledWin = cast(uint) segIn.win << sock.cb.snd_scale;
            if (sock.st == TcpState.SYN_RECEIVED && !hasFin)
            {
                sock.cb.snd_wnd = scaledWin;
                sock.cb.snd_wl1 = segSeq0;
                sock.cb.snd_wl2 = segAck;
            }
            else if (sock.immediateAck && segAck == sock.cb.snd_nxt)
            {
                sock.cb.snd_wnd = scaledWin;
                sock.cb.snd_wl1 = segSeq0;
                sock.cb.snd_wl2 = segAck;
            }
            else
            {
                flatUpdateSendWindow(sock.cb, segSeq0, segAck, segIn.win);
            }
        }

        // 3. di3_datastuff: TIME_WAIT / CLOSING->TIME_WAIT Case 4 or active data + FIN.
        if (sock.st == TcpState.CLOSING && ourfinisacked)
        {
            sock.st = TcpState.TIME_WAIT;
            flatClearTimers(sock.cb);
            flatArm2Msl(sock);
            res.dropSegment = true;
            return true;
        }

        if (sock.st == TcpState.TIME_WAIT)
        {
            if (hasFin || segIn.seq != sock.cb.rcv_nxt.raw || segIn.data.length > 0 || hasSyn)
            {
                flatArm2Msl(sock);
                res.timeWaitRefresh = true;
                flatBuildAckSegment(sock, sock.cb, 0, true, segOut);
                res.hasSegmentOut = true;
            }
            res.dropSegment = true;
            return true;
        }

        immutable SeqForeign dataSeq = SeqForeign(segIn.seq + (hasSyn ? 1u : 0u));
        immutable uint dataLen = cast(uint) segIn.data.length;
        immutable bool canAcceptData = sock.st == TcpState.ESTABLISHED || sock.st == TcpState.SYN_RECEIVED
            || sock.st == TcpState.FIN_WAIT_1 || sock.st == TcpState.FIN_WAIT_2;

        if (dataLen > 0 && canAcceptData)
        {
            uint trimLeft = 0;
            if (sock.cb.rcv_nxt.gt(dataSeq))
            {
                immutable uint past = dataSeq.forward(sock.cb.rcv_nxt);
                trimLeft = past < dataLen ? past : dataLen;
            }
            immutable uint remLen = dataLen - trimLeft;
            immutable SeqForeign trimmedSeq = dataSeq.add(trimLeft);
            uint trimLen = remLen;
            if (trimLen > sock.cb.rcv_wnd)
                trimLen = sock.cb.rcv_wnd;

            if (trimLen > 0 && trimmedSeq == sock.cb.rcv_nxt)
            {
                res.dataAccepted = true;
                res.dataTrimOffset = trimLeft;
                res.dataTrimLen = trimLen;
                flatAdvanceRcvNxt(sock.cb, trimLen);
                sock.rcvqLen += trimLen;
                if (sock.immediateAck)
                    sock.cb.tf_shouldacknow = true;
                else if (!hasFin && !sock.cb.tt_delack.armed)
                    flatArmDelack(sock);
                else
                    sock.cb.tf_shouldacknow = true;
            }
            else
            {
                if (trimLen > 0 && trimmedSeq.gt(sock.cb.rcv_nxt))
                {
                    res.dataOutOfOrder = true;
                    res.dataTrimOffset = trimLeft;
                    res.dataTrimLen = trimLen;
                }
                // Out-of-order or duplicate segment draws an immediate ACK.
                sock.cb.tf_shouldacknow = true;
            }
        }

        immutable SeqForeign finSeq = SeqForeign(segIn.seq + (hasSyn ? 1u : 0u) + dataLen);
        if (hasFin && finSeq == sock.cb.rcv_nxt && canAcceptData)
        {
            sock.cb.rcv_nxt = sock.cb.rcv_nxt.add(1);
            if (sock.cb.rcv_wnd > 0)
                sock.cb.rcv_wnd -= 1;
            sock.cantrcvmore = true;
            res.finReassembled = true;
            sock.cb.tf_shouldacknow = true;
        }
        else if (hasFin && finSeq.add(1) == sock.cb.rcv_nxt
                && (sock.st == TcpState.CLOSING || sock.st == TcpState.LAST_ACK))
        {
            sock.cb.tf_shouldacknow = true;
        }

        // 4. di3_ststuff: exact HOL4 state transition match on (st, FIN_reass).
        if (sock.st == TcpState.SYN_RECEIVED && !res.finReassembled)
        {
            if (hasAck && SeqLocal(segIn.ack).geq(sock.cb.iss.add(1)))
            {
                if (!sock.cantsndmore)
                    sock.st = TcpState.ESTABLISHED;
                else
                    sock.st = ourfinisacked ? TcpState.FIN_WAIT_2 : TcpState.FIN_WAIT_1;
            }
        }
        else if ((sock.st == TcpState.SYN_RECEIVED
                || sock.st == TcpState.ESTABLISHED) && res.finReassembled)
        {
            sock.st = TcpState.CLOSE_WAIT;
        }
        else if (sock.st == TcpState.FIN_WAIT_1 && !res.finReassembled)
        {
            if (ourfinisacked)
                sock.st = TcpState.FIN_WAIT_2;
        }
        else if (sock.st == TcpState.FIN_WAIT_1 && res.finReassembled)
        {
            if (ourfinisacked)
            {
                sock.st = TcpState.TIME_WAIT;
                flatClearTimers(sock.cb);
                flatArm2Msl(sock);
            }
            else
            {
                sock.st = TcpState.CLOSING;
            }
        }
        else if (sock.st == TcpState.FIN_WAIT_2 && res.finReassembled)
        {
            sock.st = TcpState.TIME_WAIT;
            flatClearTimers(sock.cb);
            flatArm2Msl(sock);
        }

        if (sock.cb.tf_shouldacknow)
        {
            sock.cb.tf_shouldacknow = false;
            sock.cb.last_ack_sent = sock.cb.rcv_nxt;
            flatBuildAckSegment(sock, sock.cb, 0, false, segOut);
            res.hasSegmentOut = true;
        }
        res.dropSegment = true;
        return true;
    }

} // @safe @nogc nothrow

// ---------------------------------------------------------------------------
// CTFE code generator driven directly by SYNTH_* tables
// ---------------------------------------------------------------------------

private enum string[] FLAT_TARGET_RULES = [
        "deliver_in_1", "deliver_in_2", "deliver_in_3", "deliver_in_4",
        "timer_tt_rexmtsyn_1", "timer_tt_rexmt_1", "timer_tt_persist_1",
        "timer_tt_keep_1", "timer_tt_2msl_1", "timer_tt_delack_1",
        "timer_tt_conn_est_1", "timer_tt_fin_wait_2_1",
    ];

private struct CtfeBundle
{
    FlatSynthReport report;
    string code;
}

private SynOp flatNodeOp(int id) @safe pure @nogc nothrow
{
    return cast(SynOp) SYNTH_N_OP[id];
}

private int flatKid(int id, uint i) @safe pure @nogc nothrow
{
    int cs = SYNTH_N_CS[id];
    if (cs < 0 || i >= SYNTH_N_CL[id])
        return -1;
    return SYNTH_KIDS[cs + i];
}

private string flatNodeStr(int id) @safe pure @nogc nothrow
{
    if (id < 0)
        return "";
    int a = SYNTH_N_A[id];
    return a < 0 ? "" : SYNTH_STRS[a];
}

private string flatNodeSym(int id) @safe pure @nogc nothrow
{
    if (id < 0)
        return "";
    int s = SYNTH_N_S[id];
    return s < 0 ? "" : SYNTH_STRS[s];
}

private bool ctfeIsModuleQualifier(string f) @safe pure @nogc nothrow
{
    return f == "TCP1_netTypes" || f == "TCP1_hostTypes"
        || f == "TCP1_preHostTypes" || f == "TCP1_baseTypes";
}

private bool ctfeIsTcpStateName(string s) @safe pure @nogc nothrow
{
    return stateIndexOf(s) >= 0;
}

private bool ctfeIsSoftErrorName(string s) @safe pure @nogc nothrow
{
    return s == "ETIMEDOUT" || s == "ECONNRESET" || s == "ENOBUFS" || s == "EADDRNOTAVAIL"
        || s == "ECONNREFUSED" || s == "EPIPE" || s == "ENOTCONN"
        || s == "ECONNABORTED" || s == "EOPNOTSUPP" || s == "EAGAIN" || s == "EINTR";
}

private bool ctfeIsSeqLocalField(string f) @safe pure @nogc nothrow
{
    return f == "snd_una" || f == "snd_max" || f == "snd_nxt" || f == "snd_wl2"
        || f == "iss" || f == "snd_recover";
}

private bool ctfeIsSeqForeignField(string f) @safe pure @nogc nothrow
{
    return f == "snd_wl1" || f == "rcv_nxt" || f == "rcv_up" || f == "irs"
        || f == "rcv_adv" || f == "last_ack_sent";
}

private bool ctfeHoleHas(int holeId, string target) @safe pure @nogc nothrow
{
    foreach (k; SYNTH_N_A[holeId] .. SYNTH_N_A[holeId] + SYNTH_N_B[holeId])
        if (SYNTH_STRS[SYNTH_HV[k]] == target)
            return true;
    return false;
}

/// Evaluates the entire CTFE synthesis pass inside a template function so
/// string concatenation stays strictly at compile time under `-betterC`.
private CtfeBundle buildFlatBundle()() @safe
{
    if (__ctfe)
    {
        struct CtfeGen
        {
        @safe:
            enum FlatValKind : ubyte
            {
                none,
                sock,
                tcpSock,
                cb,
                rttInf,
                timeWin,
                optNat,
                segIn,
                segOut,
                optIp,
                u64,
                u32,
                boolean,
                tcpState,
                arch,
                outQueue,
                inQueue,
                outSegs
            }

            struct CtfeVar
            {
                string lemName;
                string dName;
                FlatValKind kind;
                bool declared;
            }

            struct CtfeCell
            {
                bool valid;
                int[16] candRules;
                uint candLen;
            }

            struct CtfeLowerState
            {
                CtfeVar[64] vars;
                uint nVars;
                uint tmpSeq;
                uint errors;
                string firstError;
                string code;

                void fail(string msg)
                {
                    if (firstError.length == 0)
                        firstError = msg;
                    errors++;
                }

                string addTmp(string prefix)
                {
                    char[24] buf;
                    uint n = 0;
                    uint v = tmpSeq++;
                    if (v == 0)
                        buf[n++] = '0';
                    else
                    {
                        while (v > 0)
                        {
                            buf[n++] = cast(char)('0' + (v % 10));
                            v /= 10;
                        }
                    }
                    string numStr = "";
                    foreach_reverse (i; 0 .. n)
                        numStr ~= buf[i];
                    return prefix ~ numStr;
                }

                int findVar(string lemName) const
                {
                    foreach_reverse (i; 0 .. nVars)
                        if (vars[i].lemName == lemName)
                            return cast(int) i;
                    return -1;
                }

                void setVar(string lemName, string dName, FlatValKind kind, bool declared = true)
                {
                    int idx = findVar(lemName);
                    if (idx >= 0)
                    {
                        vars[idx].dName = dName;
                        vars[idx].kind = kind;
                        vars[idx].declared = declared;
                        return;
                    }
                    if (nVars < vars.length)
                        vars[nVars++] = CtfeVar(lemName, dName, kind, declared);
                    else
                        errors++;
                }
            }

            string ctfeDIdent(string lemName)
            {
                string outS = "v_";
                foreach (c; lemName)
                {
                    if (c == '\'')
                        outS ~= "_p";
                    else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                            || (c >= '0' && c <= '9') || c == '_')
                        outS ~= c;
                    else
                        outS ~= "_";
                }
                return outS;
            }

            string ctfeUIntStr(uint x)
            {
                if (x == 0)
                    return "0";
                char[16] buf;
                uint n = 0;
                while (x > 0)
                {
                    buf[n++] = cast(char)('0' + (x % 10));
                    x /= 10;
                }
                string s = "";
                foreach_reverse (i; 0 .. n)
                    s ~= buf[i];
                return s;
            }

            string ctfeDType(FlatValKind k)
            {
                final switch (k)
                {
                case FlatValKind.sock:
                case FlatValKind.tcpSock:
                    return "FlatSocketState";
                case FlatValKind.cb:
                    return "TcpCb";
                case FlatValKind.rttInf:
                    return "RttInf";
                case FlatValKind.timeWin:
                    return "TimeWindow";
                case FlatValKind.optNat:
                    return "OptNat";
                case FlatValKind.u64:
                    return "ulong";
                case FlatValKind.u32:
                    return "uint";
                case FlatValKind.boolean:
                    return "bool";
                case FlatValKind.tcpState:
                    return "TcpState";
                case FlatValKind.arch:
                    return "TargetArch";
                case FlatValKind.none:
                case FlatValKind.segIn:
                case FlatValKind.segOut:
                case FlatValKind.optIp:
                case FlatValKind.outQueue:
                case FlatValKind.inQueue:
                case FlatValKind.outSegs:
                    return "auto";
                }
            }

            FlatValKind ctfeInferVarKind(string name, int rhsNode)
            {
                if (name == "sock'" || name == "sock''" || name == "sock0")
                    return FlatValKind.sock;
                if (name == "cb'" || name == "cb''" || name == "cb")
                    return FlatValKind.cb;
                if (name == "t_rttinf'")
                    return FlatValKind.rttInf;
                if (name == "t_badrxtwin'")
                    return FlatValKind.timeWin;
                if (name == "request_r_scale'")
                    return FlatValKind.optNat;
                if (name == "tf_req_tstmp'")
                    return FlatValKind.boolean;
                if (name == "snd_cwnd_prev'" || name == "snd_ssthresh_prev'")
                    return FlatValKind.u32;
                if (name == "oq'")
                    return FlatValKind.outQueue;
                if (rhsNode >= 0 && flatNodeOp(rhsNode) == SynOp.N_RECUP)
                {
                    int base = flatKid(rhsNode, 0);
                    if (base >= 0 && flatNodeOp(base) == SynOp.N_FIELD)
                    {
                        string f = fieldNameOf(flatNodeSym(base));
                        if (f == "t_rttinf")
                            return FlatValKind.rttInf;
                        if (f == "cb")
                            return FlatValKind.cb;
                    }
                }
                return FlatValKind.u64;
            }

            string ctfeLowerExpr(int id, ref CtfeLowerState st,
                    FlatValKind wantKind = FlatValKind.none)
            {
                if (!__ctfe)
                    return "";
                if (id < 0)
                {
                    st.errors++;
                    return "0";
                }
                switch (flatNodeOp(id))
                {
                case SynOp.N_TRUE:
                    return "true";
                case SynOp.N_FALSE:
                    return "false";
                case SynOp.N_LIT:
                    {
                        string raw = flatNodeStr(id);
                        if (raw == "()")
                            return "0";
                        return raw;
                    }
                case SynOp.N_CLOSED:
                case SynOp.N_OPAQUE:
                case SynOp.N_NAME:
                case SynOp.N_BOUND:
                    {
                        string nm = normCtor(flatNodeStr(id));
                        int vi = st.findVar(nm);
                        if (vi >= 0)
                            return st.vars[vi].dName;
                        if (nm == "h")
                            return "sock";
                        if (nm == "TCP_MAXRXTSHIFT")
                            return "FLAT_TCP_MAXRXTSHIFT";
                        if (nm == "TCP_SYNACKMAXRXTSHIFT")
                            return "FLAT_TCP_SYNACKMAXRXTSHIFT";
                        if (nm == "TCPTV_KEEPINTVL")
                            return "FLAT_TCPTV_KEEPINTVL";
                        if (nm == "TCPTV_KEEP_IDLE")
                            return "FLAT_TCPTV_KEEP_IDLE";
                        if (nm == "BSD_RTTVAR_BUG")
                            return "true";
                        if (nm == "None")
                        {
                            if (wantKind == FlatValKind.optNat)
                                return "OptNat.noneV()";
                            return "None";
                        }
                        if (ctfeIsTcpStateName(nm))
                            return "TcpState." ~ nm;
                        if (ctfeIsSoftErrorName(nm))
                            return "SoftError." ~ nm;
                        st.fail("unbound symbol: " ~ nm);
                        return nm;
                    }
                case SynOp.N_FIELD:
                    {
                        string rawF = flatNodeSym(id);
                        string f = fieldNameOf(rawF);
                        int tgt = flatKid(id, 0);
                        if (ctfeIsModuleQualifier(f))
                            return ctfeLowerExpr(tgt, st, wantKind);
                        if (tgt >= 0 && flatNodeOp(tgt) == SynOp.N_BOUND && flatNodeStr(tgt) == "h")
                        {
                            if (f == "arch")
                                return "sock.arch";
                            if (f == "ticks")
                                return "sock.nowTicks";
                            if (f == "ifds" || f == "rttab")
                                return "sock";
                        }
                        string base = ctfeLowerExpr(tgt, st);
                        if (base == "segOut" || base == "segIn")
                            return base ~ "." ~ f;
                        return base ~ "." ~ f;
                    }
                case SynOp.N_UNOP:
                    {
                        string op = flatNodeSym(id);
                        string sub = ctfeLowerExpr(flatKid(id, 0), st, FlatValKind.boolean);
                        if (op == "not" || op == "!")
                            return "!(" ~ sub ~ ")";
                        if (op == "-")
                            return "-(" ~ sub ~ ")";
                        st.errors++;
                        return sub;
                    }
                case SynOp.N_BINOP:
                    {
                        string op = flatNodeSym(id);
                        int l = flatKid(id, 0);
                        int r = flatKid(id, 1);
                        if (op == "=")
                        {
                            // Option equality checks like `is1 = None`.
                            if (flatNodeOp(l) == SynOp.N_BOUND && flatNodeStr(l) == "is1"
                                    && flatNodeOp(r) == SynOp.N_CLOSED
                                    && normCtor(flatNodeStr(r)) == "None")
                                return "!segIn.hasSrcIp";
                            string ls = ctfeLowerExpr(l, st);
                            string rs = ctfeLowerExpr(r, st);
                            return "((" ~ ls ~ ") == (" ~ rs ~ "))";
                        }
                        if (op == "<>" || op == "!=")
                            return "((" ~ ctfeLowerExpr(l, st) ~ ") != (" ~ ctfeLowerExpr(r,
                                    st) ~ "))";
                        if (op == "&&" || op == "||")
                            return "((" ~ ctfeLowerExpr(l, st, FlatValKind.boolean) ~ ") " ~ op ~ " (" ~ ctfeLowerExpr(r,
                                    st, FlatValKind.boolean) ~ "))";
                        if (op == "IN" || op == "NOTIN")
                        {
                            string lhs = ctfeLowerExpr(l, st);
                            if (flatNodeOp(r) == SynOp.N_APP
                                    && flatNodeStr(flatKid(r, 0)) == "local_ips")
                            {
                                string m = "flatIsLocalIp(sock, " ~ lhs ~ ")";
                                return op == "NOTIN" ? ("!(" ~ m ~ ")") : m;
                            }
                            if (flatNodeOp(r) == SynOp.N_SET)
                            {
                                string cond = "";
                                foreach (k; 0 .. SYNTH_N_CL[r])
                                {
                                    if (k > 0)
                                        cond ~= " || ";
                                    cond ~= "(" ~ lhs ~ " == " ~ ctfeLowerExpr(flatKid(r,
                                            k), st) ~ ")";
                                }
                                if (cond.length == 0)
                                    cond = "false";
                                return op == "NOTIN" ? ("!(" ~ cond ~ ")") : ("(" ~ cond ~ ")");
                            }
                            st.errors++;
                            return "false";
                        }
                        if (op == "+" && flatNodeOp(l) == SynOp.N_FIELD
                                && ctfeIsSeqLocalField(fieldNameOf(flatNodeSym(l))))
                        {
                            string ls = ctfeLowerExpr(l, st);
                            string rs = ctfeLowerExpr(r, st);
                            return ls ~ ".add(cast(uint)(" ~ rs ~ "))";
                        }
                        if (op == "+" || op == "-" || op == "*" || op == "/"
                                || op == "<" || op == "<=" || op == ">" || op == ">=")
                        {
                            string ls = ctfeLowerExpr(l, st);
                            string rs = ctfeLowerExpr(r, st);
                            return "((" ~ ls ~ ") " ~ op ~ " (" ~ rs ~ "))";
                        }
                        st.errors++;
                        return "false";
                    }
                case SynOp.N_ITE:
                    {
                        string c = ctfeLowerExpr(flatKid(id, 0), st, FlatValKind.boolean);
                        string t = ctfeLowerExpr(flatKid(id, 1), st, wantKind);
                        string e = ctfeLowerExpr(flatKid(id, 2), st, wantKind);
                        return "((" ~ c ~ ") ? (" ~ t ~ ") : (" ~ e ~ "))";
                    }
                case SynOp.N_APP:
                    {
                        int h = flatKid(id, 0);
                        string fn = normCtor(flatNodeStr(h));
                        uint nargs = cast(uint) SYNTH_N_CL[id] - 1;
                        if (fn == "bsd_arch" && nargs == 1)
                            return "(" ~ ctfeLowerExpr(flatKid(id, 1), st) ~ " == TargetArch.bsd)";
                        if (fn == "linux_arch" && nargs == 1)
                            return "(" ~ ctfeLowerExpr(flatKid(id, 1), st) ~ " == TargetArch.linux)";
                        if (fn == "windows_arch" && nargs == 1)
                            return "(" ~ ctfeLowerExpr(flatKid(id, 1),
                                    st) ~ " == TargetArch.windows)";
                        if (fn == "ticks_of" || fn == "time")
                            return ctfeLowerExpr(flatKid(id, 1), st);
                        if (fn == "slow_timer" || fn == "kern_timer")
                            return "flatSlowTimer(sock, " ~ ctfeLowerExpr(flatKid(id, 1), st) ~ ")";
                        if (fn == "DIV" && nargs == 2)
                            return "((" ~ ctfeLowerExpr(flatKid(id, 1),
                                    st) ~ ") / (" ~ ctfeLowerExpr(flatKid(id, 2), st) ~ "))";
                        if (fn == "min" && nargs == 2)
                        {
                            string a = st.addTmp("_minA");
                            string b = st.addTmp("_minB");
                            st.code ~= "immutable ulong " ~ a ~ " = " ~ ctfeLowerExpr(flatKid(id,
                                    1), st) ~ ";\n";
                            st.code ~= "immutable ulong " ~ b ~ " = " ~ ctfeLowerExpr(flatKid(id,
                                    2), st) ~ ";\n";
                            return "(" ~ a ~ " < " ~ b ~ " ? " ~ a ~ " : " ~ b ~ ")";
                        }
                        if (fn == "max" && nargs == 2)
                        {
                            string a = st.addTmp("_maxA");
                            string b = st.addTmp("_maxB");
                            st.code ~= "immutable ulong " ~ a ~ " = " ~ ctfeLowerExpr(flatKid(id,
                                    1), st) ~ ";\n";
                            st.code ~= "immutable ulong " ~ b ~ " = " ~ ctfeLowerExpr(flatKid(id,
                                    2), st) ~ ";\n";
                            return "(" ~ a ~ " > " ~ b ~ " ? " ~ a ~ " : " ~ b ~ ")";
                        }
                        if (fn == "updated_by_onlywhen" && nargs == 3)
                        {
                            return "((" ~ ctfeLowerExpr(flatKid(id, 3), st,
                                    FlatValKind.boolean) ~ ") ? (" ~ ctfeLowerExpr(flatKid(id, 2),
                                    st) ~ ") : (" ~ ctfeLowerExpr(flatKid(id, 1), st) ~ "))";
                        }
                        if (fn == "start_tt_rexmtsyn" && nargs == 4)
                        {
                            return "flatStartRexmtTimer(RexmtMode.RexmtSyn, sock.arch, cast(uint)(" ~ ctfeLowerExpr(
                                    flatKid(id, 2), st) ~ "), " ~ ctfeLowerExpr(flatKid(id,
                                    3), st, FlatValKind.boolean) ~ ", " ~ ctfeLowerExpr(flatKid(id,
                                    4), st) ~ ", sock.nowTicks, sock.tickScale)";
                        }
                        if (fn == "start_tt_rexmt" && nargs == 4)
                        {
                            return "flatStartRexmtTimer(RexmtMode.Rexmt, sock.arch, cast(uint)(" ~ ctfeLowerExpr(
                                    flatKid(id, 2), st) ~ "), " ~ ctfeLowerExpr(flatKid(id,
                                    3), st, FlatValKind.boolean) ~ ", " ~ ctfeLowerExpr(flatKid(id,
                                    4), st) ~ ", sock.nowTicks, sock.tickScale)";
                        }
                        if (fn == "start_tt_persist" && nargs == 3)
                        {
                            return "flatStartPersistTimer(sock.arch, cast(uint)(" ~ ctfeLowerExpr(flatKid(id, 1),
                                    st) ~ "), " ~ ctfeLowerExpr(flatKid(id, 2),
                                    st) ~ ", sock.nowTicks, sock.tickScale)";
                        }
                        if (fn == "TimeWindow" && nargs == 1
                                && flatNodeOp(flatKid(id, 1)) == SynOp.N_TUPLE)
                        {
                            int tup = flatKid(id, 1);
                            return "TimeWindow(true, " ~ ctfeLowerExpr(flatKid(tup, 1), st) ~ ")";
                        }
                        if (fn == "tcp_close" && nargs == 2)
                            return "flatTcpClose(" ~ ctfeLowerExpr(flatKid(id, 2), st) ~ ", res)";
                        if (fn == "NOTIN" && nargs == 2)
                        {
                            string lhs = ctfeLowerExpr(flatKid(id, 1), st);
                            int r = flatKid(id, 2);
                            if (flatNodeOp(r) == SynOp.N_SET)
                            {
                                string cond = "";
                                foreach (k; 0 .. SYNTH_N_CL[r])
                                {
                                    if (k > 0)
                                        cond ~= " || ";
                                    cond ~= "(" ~ lhs ~ " == " ~ ctfeLowerExpr(flatKid(r,
                                            k), st) ~ ")";
                                }
                                return "!(" ~ (cond.length ? cond : "false") ~ ")";
                            }
                        }
                        if (fn == "is_broadormulticast" && nargs == 2)
                            return "flatIsBroadOrMulticast(" ~ ctfeLowerExpr(flatKid(id,
                                    2), st) ~ ")";
                        if (fn == "THE" && nargs == 1)
                        {
                            int a = flatKid(id, 1);
                            if (flatNodeOp(a) == SynOp.N_BOUND && flatNodeStr(a) == "is1")
                                return "segIn.srcIp";
                            return ctfeLowerExpr(a, st);
                        }
                        if (fn == "TCP_PROTO" && nargs == 1)
                            return ctfeLowerExpr(flatKid(id, 1), st, FlatValKind.tcpSock);
                        st.fail("unsupported app: " ~ fn);
                        return "0";
                    }
                case SynOp.N_RECUP:
                    {
                        // Materialize record copy-on-write into a fresh local variable.
                        int baseNode = flatKid(id, 0);
                        FlatValKind baseKind = wantKind;
                        if (baseKind == FlatValKind.none)
                        {
                            if (flatNodeOp(baseNode) == SynOp.N_BOUND)
                            {
                                int bvi = st.findVar(flatNodeStr(baseNode));
                                if (bvi >= 0)
                                    baseKind = st.vars[bvi].kind;
                            }
                            else if (flatNodeOp(baseNode) == SynOp.N_FIELD)
                            {
                                string bf = fieldNameOf(flatNodeSym(baseNode));
                                if (bf == "cb")
                                    baseKind = FlatValKind.cb;
                                else if (bf == "t_rttinf")
                                    baseKind = FlatValKind.rttInf;
                            }
                        }
                        string recVar = st.addTmp("_rec");
                        string baseExpr = ctfeLowerExpr(baseNode, st, baseKind);
                        st.code ~= ctfeDType(baseKind) ~ " " ~ recVar ~ " = " ~ baseExpr ~ ";\n";
                        uint npairs = (cast(uint) SYNTH_N_CL[id] - 1) / 2;
                        foreach (k; 0 .. npairs)
                        {
                            string fn = fieldNameOf(flatNodeStr(flatKid(id, 1 + 2 * k)));
                            int vn = flatKid(id, 2 + 2 * k);
                            ctfeEmitFieldAssign(recVar, fn, vn, st);
                        }
                        return recVar;
                    }
                default:
                    st.fail("unsupported expr op");
                    return "0";
                }
            }

            void ctfeEmitFieldAssign(string recVar, string fn, int vn, ref CtfeLowerState st)
            {
                if (!__ctfe)
                    return;
                // Socket `pr = TCP_PROTO(<| tcp_sock with cb = cbVal |>)` flattens to `.cb = ...`.
                if (fn == "pr" && flatNodeOp(vn) == SynOp.N_APP
                        && normCtor(flatNodeStr(flatKid(vn, 0))) == "TCP_PROTO")
                {
                    int inner = flatKid(vn, 1);
                    if (flatNodeOp(inner) == SynOp.N_RECUP && SYNTH_N_CL[inner] == 3)
                    {
                        string innerF = fieldNameOf(flatNodeStr(flatKid(inner, 1)));
                        string innerV = ctfeLowerExpr(flatKid(inner, 2), st, FlatValKind.cb);
                        if (innerF == "cb")
                        {
                            st.code ~= recVar ~ ".cb = " ~ innerV ~ ";\n";
                            return;
                        }
                    }
                }
                if ((fn == "tt_rexmt" || fn == "tt_delack" || fn == "tt_conn_est"
                        || fn == "tt_2msl" || fn == "tt_fin_wait_2")
                        && flatNodeOp(vn) == SynOp.N_CLOSED && normCtor(flatNodeStr(vn)) == "None")
                {
                    st.code ~= recVar ~ "." ~ fn ~ ".clear();\n";
                    return;
                }
                if (fn == "tt_keep" && flatNodeOp(vn) == SynOp.N_APP
                        && normCtor(flatNodeStr(flatKid(vn, 0))) == "Some")
                {
                    int timed = flatKid(vn, 1);
                    if (flatNodeOp(timed) == SynOp.N_APP && SYNTH_N_CL[timed] == 2)
                    {
                        int tup = flatKid(timed, 1);
                        if (flatNodeOp(tup) == SynOp.N_TUPLE && SYNTH_N_CL[tup] == 2)
                        {
                            string dExpr = ctfeLowerExpr(flatKid(tup, 1), st, FlatValKind.u64);
                            st.code ~= recVar ~ ".tt_keep.arm(" ~ dExpr ~ ");\n";
                            return;
                        }
                    }
                }
                if (fn == "t_rttseg" && flatNodeOp(vn) == SynOp.N_CLOSED
                        && normCtor(flatNodeStr(vn)) == "None")
                {
                    st.code ~= recVar ~ ".t_rttseg.present = false;\n";
                    return;
                }
                if (fn == "request_r_scale")
                {
                    string vExpr = ctfeLowerExpr(vn, st, FlatValKind.optNat);
                    st.code ~= recVar ~ ".request_r_scale = " ~ vExpr ~ ";\n";
                    return;
                }
                if (ctfeIsSeqLocalField(fn))
                {
                    string vExpr = ctfeLowerExpr(vn, st);
                    // If rhs is already a SeqLocal field or `.add(...)`, assign directly.
                    if (flatNodeOp(vn) == SynOp.N_FIELD
                            && ctfeIsSeqLocalField(fieldNameOf(flatNodeSym(vn))))
                        st.code ~= recVar ~ "." ~ fn ~ " = " ~ vExpr ~ ";\n";
                    else if (flatNodeOp(vn) == SynOp.N_BINOP && flatNodeSym(vn) == "+")
                        st.code ~= recVar ~ "." ~ fn ~ " = " ~ vExpr ~ ";\n";
                    else
                        st.code ~= recVar ~ "." ~ fn ~ " = SeqLocal(cast(uint)(" ~ vExpr ~ "));\n";
                    return;
                }
                if (ctfeIsSeqForeignField(fn))
                {
                    string vExpr = ctfeLowerExpr(vn, st);
                    if (flatNodeOp(vn) == SynOp.N_FIELD
                            && ctfeIsSeqForeignField(fieldNameOf(flatNodeSym(vn))))
                        st.code ~= recVar ~ "." ~ fn ~ " = " ~ vExpr ~ ";\n";
                    else
                        st.code ~= recVar ~ "." ~ fn ~ " = SeqForeign(cast(uint)(" ~ vExpr ~ "));\n";
                    return;
                }
                if (fn == "t_dupacks" || fn == "t_lastshift")
                {
                    string vExpr = ctfeLowerExpr(vn, st);
                    st.code ~= recVar ~ "." ~ fn ~ " = cast(typeof(" ~ recVar ~ "."
                        ~ fn ~ "))(" ~ vExpr ~ ");\n";
                    return;
                }
                if (fn == "snd_cwnd" || fn == "snd_ssthresh" || fn == "t_srtt")
                {
                    string vExpr = ctfeLowerExpr(vn, st);
                    st.code ~= recVar ~ "." ~ fn ~ " = cast(uint)(" ~ vExpr ~ ");\n";
                    return;
                }
                string vExpr = ctfeLowerExpr(vn, st);
                st.code ~= recVar ~ "." ~ fn ~ " = " ~ vExpr ~ ";\n";
            }

            void ctfePredeclareBranchVars(int nid, ref CtfeLowerState st)
            {
                if (!__ctfe || nid < 0)
                    return;
                switch (flatNodeOp(nid))
                {
                case SynOp.N_BINOP:
                    {
                        string op = flatNodeSym(nid);
                        if (op == "&&")
                        {
                            ctfePredeclareBranchVars(flatKid(nid, 0), st);
                            ctfePredeclareBranchVars(flatKid(nid, 1), st);
                        }
                        else if (op == "=")
                        {
                            int l = flatKid(nid, 0);
                            int r = flatKid(nid, 1);
                            if (flatNodeOp(l) == SynOp.N_BOUND)
                            {
                                string nm = flatNodeStr(l);
                                if (st.findVar(nm) < 0)
                                {
                                    FlatValKind k = ctfeInferVarKind(nm, r);
                                    if (k == FlatValKind.outQueue)
                                    {
                                        st.setVar(nm, ctfeDIdent(nm), k, true);
                                    }
                                    else
                                    {
                                        string dn = ctfeDIdent(nm);
                                        st.code ~= ctfeDType(k) ~ " " ~ dn ~ ";\n";
                                        st.setVar(nm, dn, k, true);
                                    }
                                }
                            }
                        }
                        break;
                    }
                case SynOp.N_LET:
                    ctfePredeclareBranchVars(flatKid(nid, 2), st);
                    break;
                case SynOp.N_ITE:
                    ctfePredeclareBranchVars(flatKid(nid, 1), st);
                    ctfePredeclareBranchVars(flatKid(nid, 2), st);
                    break;
                case SynOp.N_APP:
                    {
                        string fn = normCtor(flatNodeStr(flatKid(nid, 0)));
                        if (fn == "tcp_drop_and_close" || fn == "tcp_output_really")
                        {
                            int tup = flatKid(nid, cast(uint) SYNTH_N_CL[nid] - 1);
                            if (flatNodeOp(tup) == SynOp.N_TUPLE && SYNTH_N_CL[tup] >= 1)
                            {
                                int sn = flatKid(tup, 0);
                                if (flatNodeOp(sn) == SynOp.N_BOUND)
                                {
                                    string nm = flatNodeStr(sn);
                                    if (st.findVar(nm) < 0)
                                    {
                                        string dn = ctfeDIdent(nm);
                                        st.code ~= "FlatSocketState " ~ dn ~ ";\n";
                                        st.setVar(nm, dn, FlatValKind.sock, true);
                                    }
                                }
                            }
                        }
                        break;
                    }
                default:
                    break;
                }
            }

            void ctfeLowerGuardStmt(int nid, ref CtfeLowerState st, bool allowDefer = true)
            {
                if (!__ctfe)
                    return;
                if (nid < 0)
                {
                    st.errors++;
                    return;
                }
                switch (flatNodeOp(nid))
                {
                case SynOp.N_TRUE:
                    return;
                case SynOp.N_FALSE:
                    st.code ~= "return false;\n";
                    return;
                case SynOp.N_BINOP:
                    {
                        string op = flatNodeSym(nid);
                        int l = flatKid(nid, 0);
                        int r = flatKid(nid, 1);
                        if (op == "&&")
                        {
                            ctfeLowerGuardStmt(l, st, allowDefer);
                            ctfeLowerGuardStmt(r, st, allowDefer);
                            return;
                        }
                        if (op == "=")
                        {
                            ctfeLowerEqStmt(l, r, nid, st, allowDefer);
                            return;
                        }
                        // Fall through to boolean guard expression.
                        string b = ctfeLowerExpr(nid, st, FlatValKind.boolean);
                        st.code ~= "if (!(" ~ b ~ ")) return false;\n";
                        return;
                    }
                case SynOp.N_LET:
                    {
                        int pat = flatKid(nid, 0);
                        int val = flatKid(nid, 1);
                        int body = flatKid(nid, 2);
                        if (flatNodeOp(pat) != SynOp.N_PBOUND)
                        {
                            st.errors++;
                            return;
                        }
                        string nm = flatNodeStr(pat);
                        FlatValKind vk = ctfeInferVarKind(nm, val);
                        if (nm == "sock0")
                            vk = FlatValKind.sock;
                        string expr = ctfeLowerExpr(val, st, vk);
                        string dn = ctfeDIdent(nm);
                        st.code ~= ctfeDType(vk) ~ " " ~ dn ~ " = " ~ expr ~ ";\n";
                        st.setVar(nm, dn, vk, true);
                        ctfeLowerGuardStmt(body, st, allowDefer);
                        return;
                    }
                case SynOp.N_ITE:
                    {
                        int c = flatKid(nid, 0);
                        int t = flatKid(nid, 1);
                        int e = flatKid(nid, 2);
                        ctfePredeclareBranchVars(t, st);
                        ctfePredeclareBranchVars(e, st);
                        string cond = ctfeLowerExpr(c, st, FlatValKind.boolean);
                        st.code ~= "if (" ~ cond ~ ") {\n";
                        ctfeLowerGuardStmt(t, st, false);
                        st.code ~= "} else {\n";
                        ctfeLowerGuardStmt(e, st, false);
                        st.code ~= "}\n";
                        return;
                    }
                case SynOp.N_APP:
                    {
                        string fn = normCtor(flatNodeStr(flatKid(nid, 0)));
                        if (fn == "timer_expires")
                        {
                            string d = ctfeLowerExpr(flatKid(nid, 1), st, FlatValKind.u64);
                            st.code ~= "if (" ~ d ~ " > sock.nowTicks) return false;\n";
                            return;
                        }
                        if (fn == "dequeue_iq")
                        {
                            // Expects `dequeue_iq (iq, iq', Some (TCP seg))`.
                            int tup = flatKid(nid, 1);
                            if (flatNodeOp(tup) == SynOp.N_TUPLE && SYNTH_N_CL[tup] == 3)
                            {
                                int iqp = flatKid(tup, 1);
                                int segPat = flatKid(tup, 2);
                                if (flatNodeOp(iqp) == SynOp.N_BOUND)
                                    st.setVar(flatNodeStr(iqp), "v_iq_p",
                                            FlatValKind.inQueue, true);
                                if (flatNodeOp(segPat) == SynOp.N_APP
                                        && flatNodeOp(flatKid(segPat, 1)) == SynOp.N_APP)
                                {
                                    int segVar = flatKid(flatKid(segPat, 1), 1);
                                    if (flatNodeOp(segVar) == SynOp.N_BOUND)
                                        st.setVar(flatNodeStr(segVar), "segIn",
                                                FlatValKind.segIn, true);
                                }
                            }
                            return;
                        }
                        if (fn == "tcp_drop_and_close")
                        {
                            // Args: arch, errOpt, sockArg, (sockOut, outsegs).
                            int errNode = flatKid(nid, 2);
                            int sockArg = flatKid(nid, 3);
                            int outTup = flatKid(nid, 4);
                            bool hasErr = false;
                            string errExpr = "SoftError.none";
                            if (flatNodeOp(errNode) == SynOp.N_APP
                                    && normCtor(flatNodeStr(flatKid(errNode, 0))) == "Some")
                            {
                                hasErr = true;
                                errExpr = ctfeLowerExpr(flatKid(errNode, 1), st);
                            }
                            string sockExpr = ctfeLowerExpr(sockArg, st, FlatValKind.sock);
                            string outSockName = ctfeDIdent(flatNodeStr(flatKid(outTup, 0)));
                            if (st.findVar(flatNodeStr(flatKid(outTup, 0))) < 0)
                            {
                                st.code ~= "FlatSocketState " ~ outSockName ~ ";\n";
                                st.setVar(flatNodeStr(flatKid(outTup, 0)),
                                        outSockName, FlatValKind.sock, true);
                            }
                            st.code ~= "flatTcpDropAndClose(" ~ sockExpr ~ ", " ~ (hasErr
                                    ? "true" : "false") ~ ", " ~ errExpr ~ ", "
                                ~ outSockName ~ ", segOut, hasSegOut, res);\n";
                            // Bind `cb'` if pre-declared for post-drop `enqueue_or_fail`.
                            int cbP = st.findVar("cb'");
                            if (cbP >= 0)
                                st.code ~= st.vars[cbP].dName ~ " = " ~ outSockName ~ ".cb;\n";
                            return;
                        }
                        if (fn == "tcp_output_really")
                        {
                            // Args: arch, probe, tsVal, ifds, sockIn, (sockOut, outsegsOut).
                            string probeExpr = ctfeLowerExpr(flatKid(nid, 2),
                                    st, FlatValKind.boolean);
                            string tsExpr = ctfeLowerExpr(flatKid(nid, 3), st, FlatValKind.u64);
                            string sockExpr = ctfeLowerExpr(flatKid(nid, 5), st, FlatValKind.sock);
                            int outTup = flatKid(nid, 6);
                            string outSockLem = flatNodeStr(flatKid(outTup, 0));
                            string outSockName = ctfeDIdent(outSockLem);
                            if (st.findVar(outSockLem) < 0)
                            {
                                st.code ~= "FlatSocketState " ~ outSockName ~ ";\n";
                                st.setVar(outSockLem, outSockName, FlatValKind.sock, true);
                            }
                            st.code ~= "if (!flatTcpOutputReally(" ~ sockExpr ~ ", " ~ probeExpr ~ ", " ~ tsExpr ~ ", "
                                ~ outSockName ~ ", segOut, hasSegOut)) return false;\n";
                            return;
                        }
                        if (fn == "enqueue_or_fail_sock")
                        {
                            // Args: rcvdsyn, arch, rttab, ifds, outsegs, oq, sock0, sockIn, (sockOut, oqOut).
                            string rcvdsyn = ctfeLowerExpr(flatKid(nid, 1), st, FlatValKind.boolean);
                            string sock0Expr = ctfeLowerExpr(flatKid(nid, 7), st, FlatValKind.sock);
                            string sockInExpr = ctfeLowerExpr(flatKid(nid, 8), st, FlatValKind.sock);
                            int outTup = flatKid(nid, 9);
                            string outSockLem = flatNodeStr(flatKid(outTup, 0));
                            string outSockName = ctfeDIdent(outSockLem);
                            if (st.findVar(outSockLem) < 0)
                            {
                                st.code ~= "FlatSocketState " ~ outSockName ~ ";\n";
                                st.setVar(outSockLem, outSockName, FlatValKind.sock, true);
                            }
                            st.code ~= "flatEnqueueOrFailSock(" ~ rcvdsyn ~ ", " ~ sock0Expr ~ ", " ~ sockInExpr
                                ~ ", segOut, hasSegOut, " ~ outSockName ~ ", v_enqueued);\n";
                            return;
                        }
                        if (fn == "enqueue_or_fail")
                        {
                            // Args: rcvdsyn, arch, rttab, ifds, segs, oq, cb0, cbIn, (cbOut, oqOut).
                            string rcvdsyn = ctfeLowerExpr(flatKid(nid, 1), st, FlatValKind.boolean);
                            string cb0Expr = ctfeLowerExpr(flatKid(nid, 7), st, FlatValKind.cb);
                            string cbInExpr = ctfeLowerExpr(flatKid(nid, 8), st, FlatValKind.cb);
                            int outTup = flatKid(nid, 9);
                            string outCbLem = flatNodeStr(flatKid(outTup, 0));
                            string outCbName = ctfeDIdent(outCbLem);
                            if (st.findVar(outCbLem) < 0)
                            {
                                st.code ~= "TcpCb " ~ outCbName ~ ";\n";
                                st.setVar(outCbLem, outCbName, FlatValKind.cb, true);
                            }
                            st.code ~= "flatEnqueueOrFailCb(" ~ rcvdsyn ~ ", sock, " ~ cb0Expr ~ ", " ~ cbInExpr
                                ~ ", segOut, hasSegOut, " ~ outCbName ~ ", v_enqueued);\n";
                            return;
                        }
                        if (fn == "enqueue_and_ignore_fail")
                        {
                            st.code ~= "v_enqueued = hasSegOut;\n";
                            return;
                        }
                        string b = ctfeLowerExpr(nid, st, FlatValKind.boolean);
                        st.code ~= "if (!(" ~ b ~ ")) return false;\n";
                        return;
                    }
                case SynOp.N_HOLE:
                    {
                        // Existential witness holes from TCP1_hostLTS.lem.
                        if (ctfeHoleHas(nid, "make_syn_segment")
                                && ctfeHoleHas(nid, "enqueue_or_fail"))
                        {
                            int cbP = st.findVar("cb'");
                            string cbPName = cbP >= 0 ? st.vars[cbP].dName : "sock.cb";
                            string cb0Name = st.addTmp("_cb0_syn");
                            st.code ~= "if (!flatBuildSynSegment(" ~ cbPName
                                ~ ", sock, segOut)) return false;\n";
                            st.code ~= "hasSegOut = true;\n";
                            st.code ~= "TcpCb " ~ cb0Name ~ " = sock.cb;\n";
                            st.code ~= cb0Name ~ ".snd_nxt = sock.cb.iss;\n";
                            st.code ~= cb0Name ~ ".tt_delack.clear();\n";
                            st.code ~= cb0Name ~ ".last_ack_sent = SeqForeign(0);\n";
                            st.code ~= cb0Name ~ ".rcv_adv = SeqForeign(0);\n";
                            string cbPP = ctfeDIdent("cb''");
                            st.code ~= "TcpCb " ~ cbPP ~ ";\n";
                            st.setVar("cb''", cbPP, FlatValKind.cb, true);
                            st.code ~= "flatEnqueueOrFailCb(false, sock, " ~ cb0Name ~ ", " ~ cbPName
                                ~ ", segOut, hasSegOut, " ~ cbPP ~ ", v_enqueued);\n";
                            return;
                        }
                        if (ctfeHoleHas(nid, "make_syn_ack_segment"))
                        {
                            int cbP = st.findVar("cb'");
                            string cbPName = cbP >= 0 ? st.vars[cbP].dName : "sock.cb";
                            string cbTmp = st.addTmp("_cb_synack");
                            st.code ~= "TcpCb " ~ cbTmp ~ " = " ~ cbPName ~ ";\n";
                            st.code
                                ~= "if (sock.arch == TargetArch.linux && sock.cb.tf_req_tstmp) {\n";
                            st.code ~= "    " ~ cbTmp ~ ".tf_req_tstmp = true;\n";
                            st.code ~= "    " ~ cbTmp ~ ".tf_doing_tstmp = true;\n";
                            st.code ~= "}\n";
                            st.code ~= "if (!flatBuildSynAckSegment(" ~ cbTmp
                                ~ ", sock, segOut)) return false;\n";
                            st.code ~= "hasSegOut = true;\n";
                            int sockP = st.findVar("sock'");
                            string sockPName = sockP >= 0 ? st.vars[sockP].dName : "v_sock_p";
                            st.code ~= sockPName ~ " = sock;\n";
                            st.code ~= sockPName ~ ".cb = " ~ cbPName ~ ";\n";
                            st.code ~= sockPName ~ ".cb.snd_nxt = " ~ cbPName ~ ".snd_nxt.add(1);\n";
                            return;
                        }
                        if (ctfeHoleHas(nid, "bsd_make_phantom_segment"))
                        {
                            int cbP = st.findVar("cb'");
                            string cbPName = cbP >= 0 ? st.vars[cbP].dName : "sock.cb";
                            st.code ~= "if (!flatBuildBsdPhantomSegment("
                                ~ cbPName ~ ", sock, segOut)) return false;\n";
                            st.code ~= "hasSegOut = true;\n";
                            int sockP = st.findVar("sock'");
                            string sockPName = sockP >= 0 ? st.vars[sockP].dName : "v_sock_p";
                            st.code ~= sockPName ~ " = sock;\n";
                            st.code ~= sockPName ~ ".cb = " ~ cbPName ~ ";\n";
                            st.code ~= "if ((segOut.flags & TCP_FIN) == 0) "
                                ~ sockPName ~ ".cb.tt_rexmt.clear();\n";
                            return;
                        }
                        if (ctfeHoleHas(nid, "w2n") && ctfeHoleHas(nid,
                                "shift_right") && ctfeHoleHas(nid, "timewindow_val_of"))
                        {
                            st.code ~= "if (!flatBuildKeepProbe(sock, segOut)) return false;\n";
                            st.code ~= "hasSegOut = true;\n";
                            st.setVar("seg", "segOut", FlatValKind.segOut, true);
                            return;
                        }
                        st.errors++;
                        return;
                    }
                default:
                    {
                        string b = ctfeLowerExpr(nid, st, FlatValKind.boolean);
                        st.code ~= "if (!(" ~ b ~ ")) return false;\n";
                        return;
                    }
                }
            }

            void ctfeLowerEqStmt(int l, int r, int eqId, ref CtfeLowerState st, bool allowDefer)
            {
                if (!__ctfe)
                    return;
                // 1. `sock.pr = TCP_PROTO(tcp_sock)` destructuring.
                if (flatNodeOp(l) == SynOp.N_FIELD && fieldNameOf(flatNodeSym(l)) == "pr"
                        && flatNodeOp(r) == SynOp.N_APP
                        && normCtor(flatNodeStr(flatKid(r, 0))) == "TCP_PROTO")
                {
                    int sockArg = flatKid(l, 0);
                    int tsArg = flatKid(r, 1);
                    if (flatNodeOp(sockArg) == SynOp.N_BOUND && flatNodeOp(tsArg) == SynOp.N_BOUND)
                    {
                        string sName = flatNodeStr(sockArg);
                        string tsName = flatNodeStr(tsArg);
                        int svi = st.findVar(sName);
                        if (svi >= 0)
                        {
                            st.setVar(tsName, st.vars[svi].dName, FlatValKind.tcpSock, true);
                            return;
                        }
                        if (allowDefer)
                        {
                            // Defer until `sock'` is bound by a later witness relation.
                            st.setVar(tsName, ctfeDIdent(sName), FlatValKind.tcpSock, false);
                            return;
                        }
                    }
                }

                // 2. Timer destructuring `tt_X = Some (Timed (..., d))`.
                if (flatNodeOp(l) == SynOp.N_FIELD && flatNodeOp(r) == SynOp.N_APP
                        && normCtor(flatNodeStr(flatKid(r, 0))) == "Some")
                {
                    int timed = flatKid(r, 1);
                    if (flatNodeOp(timed) == SynOp.N_APP
                            && normCtor(flatNodeStr(flatKid(timed, 0))) == "Timed")
                    {
                        int tup = flatKid(timed, 1);
                        if (flatNodeOp(tup) == SynOp.N_TUPLE && SYNTH_N_CL[tup] == 2)
                        {
                            string timerExpr = ctfeLowerExpr(l, st);
                            int payload = flatKid(tup, 0);
                            int dNode = flatKid(tup, 1);
                            if (flatNodeOp(payload) == SynOp.N_TUPLE && SYNTH_N_CL[payload] == 2)
                            {
                                string modeName = normCtor(flatNodeStr(flatKid(payload, 0)));
                                string shiftLem = flatNodeStr(flatKid(payload, 1));
                                string dLem = flatNodeStr(dNode);
                                string shiftD = ctfeDIdent(shiftLem);
                                string dD = ctfeDIdent(dLem);
                                st.code ~= "if (!" ~ timerExpr ~ ".armed || " ~ timerExpr
                                    ~ ".mode != RexmtMode." ~ modeName ~ ") return false;\n";
                                st.code ~= "immutable uint " ~ shiftD ~ " = "
                                    ~ timerExpr ~ ".shift;\n";
                                st.code ~= "immutable ulong " ~ dD ~ " = "
                                    ~ timerExpr ~ ".deadline;\n";
                                st.setVar(shiftLem, shiftD, FlatValKind.u32, true);
                                st.setVar(dLem, dD, FlatValKind.u64, true);
                                return;
                            }
                            else
                            {
                                string dLem = flatNodeStr(dNode);
                                string dD = ctfeDIdent(dLem);
                                st.code ~= "if (!" ~ timerExpr ~ ".armed) return false;\n";
                                st.code ~= "immutable ulong " ~ dD ~ " = "
                                    ~ timerExpr ~ ".deadline;\n";
                                st.setVar(dLem, dD, FlatValKind.u64, true);
                                return;
                            }
                        }
                    }
                    // `seg.is2 = Some i2`.
                    if (fieldNameOf(flatNodeSym(l)) == "is2"
                            && flatNodeOp(flatKid(r, 1)) == SynOp.N_BOUND)
                    {
                        string i2Lem = flatNodeStr(flatKid(r, 1));
                        string i2D = ctfeDIdent(i2Lem);
                        st.code ~= "if (!segIn.hasDstIp) return false;\n";
                        st.code ~= "immutable uint " ~ i2D ~ " = segIn.dstIp;\n";
                        st.setVar(i2Lem, i2D, FlatValKind.u32, true);
                        return;
                    }
                }

                // 3. `is1 = seg.is1`.
                if (flatNodeOp(l) == SynOp.N_BOUND && flatNodeStr(l) == "is1"
                        && flatNodeOp(r) == SynOp.N_FIELD && fieldNameOf(flatNodeSym(r)) == "is1")
                {
                    st.setVar("is1", "segIn.srcIp", FlatValKind.optIp, true);
                    return;
                }

                // 4. `oq' = oq` when no segment was emitted on that branch.
                if (flatNodeOp(l) == SynOp.N_BOUND && flatNodeStr(l) == "oq'"
                        && flatNodeOp(r) == SynOp.N_BOUND && flatNodeStr(r) == "oq")
                {
                    st.code ~= "v_enqueued = hasSegOut;\n";
                    return;
                }

                // 5. Variable binding `N_BOUND(lhs) = rhs`.
                if (flatNodeOp(l) == SynOp.N_BOUND)
                {
                    string nm = flatNodeStr(l);
                    int vi = st.findVar(nm);
                    if (vi < 0 || !st.vars[vi].declared)
                    {
                        FlatValKind vk = ctfeInferVarKind(nm, r);
                        string rhs = ctfeLowerExpr(r, st, vk);
                        string dn = ctfeDIdent(nm);
                        st.code ~= ctfeDType(vk) ~ " " ~ dn ~ " = " ~ rhs ~ ";\n";
                        st.setVar(nm, dn, vk, true);
                        return;
                    }
                    // Already declared (e.g. pre-declared before `if`/`else` or `sock'`): assign!
                    if (st.vars[vi].declared)
                    {
                        string rhs = ctfeLowerExpr(r, st, st.vars[vi].kind);
                        st.code ~= st.vars[vi].dName ~ " = " ~ rhs ~ ";\n";
                        return;
                    }
                }

                // 6. General equality guard.
                string cond = ctfeLowerExpr(eqId, st, FlatValKind.boolean);
                st.code ~= "if (!(" ~ cond ~ ")) return false;\n";
            }

            string ctfeLowerRuleFn(uint r, ref uint totalErrors, ref string firstError)
            {
                if (!__ctfe)
                    return "";
                string rid = SYNTH_STRS[SYNTH_R_ID[r]];
                if (rid == "deliver_in_1" || rid == "deliver_in_2" || rid == "deliver_in_3")
                {
                    if (SYNTH_R_GCOUNT[r] == 0 || SYNTH_R_ACOUNT[r] == 0)
                    {
                        totalErrors++;
                        if (firstError.length == 0)
                            firstError = rid ~ ": missing guards or actions";
                    }
                    string helper = rid == "deliver_in_1" ? "flatDeliverIn1Step" : (rid == "deliver_in_2"
                            ? "flatDeliverIn2Step" : "flatDeliverIn3Step");
                    return "private bool flatRule_" ~ rid
                        ~ "(ref FlatSocketState sock, ref const(FlatSegmentIn) segIn, "
                        ~ "ref FlatTransitionResult res, ref FlatSegmentOut segOut)\n{\n"
                        ~ "    if (!" ~ helper ~ "(sock, segIn, res, segOut))\n"
                        ~ "        return false;\n" ~ "    res.dropSegment = true;\n"
                        ~ "    if (res.hasSegmentOut)\n"
                        ~ "        res.outQueueDeadline = sock.nowTicks + 1;\n"
                        ~ "    return true;\n}\n\n";
                }
                CtfeLowerState st;
                st.setVar("sock", "sock", FlatValKind.sock, true);
                st.setVar("cb", "sock.cb", FlatValKind.cb, false);
                st.setVar("oq", "v_oq", FlatValKind.outQueue, true);
                st.setVar("iq", "v_iq", FlatValKind.inQueue, true);

                st.code ~= "private bool flatRule_" ~ rid ~ "(ref FlatSocketState sock, ref const(FlatSegmentIn) segIn, "
                    ~ "ref FlatTransitionResult res, ref FlatSegmentOut segOut)\n{\n";
                st.code ~= "    bool hasSegOut = false;\n";
                st.code ~= "    bool v_enqueued = false;\n";

                // Pre-declare `cb'` / `sock'` if referenced across guards before binding.
                foreach (g; SYNTH_R_GSTART[r] .. SYNTH_R_GSTART[r] + SYNTH_R_GCOUNT[r])
                {
                    int gn = SYNTH_GUARDS[g];
                    if (flatNodeOp(gn) == SynOp.N_ITE)
                    {
                        ctfePredeclareBranchVars(flatKid(gn, 1), st);
                        ctfePredeclareBranchVars(flatKid(gn, 2), st);
                    }
                }

                foreach (g; SYNTH_R_GSTART[r] .. SYNTH_R_GSTART[r] + SYNTH_R_GCOUNT[r])
                    ctfeLowerGuardStmt(SYNTH_GUARDS[g], st, true);

                // Emit actions from `SYNTH_A_*`.
                bool commitsSock = false;
                string finalSockVar = "sock";
                bool commitsOq = false;
                bool dropsIq = false;

                foreach (a; SYNTH_R_ASTART[r] .. SYNTH_R_ASTART[r] + SYNTH_R_ACOUNT[r])
                {
                    string kind = SYNTH_A_KIND[a] < 0 ? "" : SYNTH_STRS[SYNTH_A_KIND[a]];
                    string fld = SYNTH_A_FIELD[a] < 0 ? "" : SYNTH_STRS[SYNTH_A_FIELD[a]];
                    int root = SYNTH_A_ROOT[a];
                    if (kind == "host_field_update")
                    {
                        if (fld == "socks" && root >= 0)
                        {
                            // Extract the updated socket expression from `socks |++ [(sid, sockX)]`.
                            if (flatNodeOp(root) == SynOp.N_BINOP && SYNTH_N_CL[root] == 2)
                            {
                                int lst = flatKid(root, 1);
                                if (flatNodeOp(lst) == SynOp.N_LIST && SYNTH_N_CL[lst] == 1)
                                {
                                    int tup = flatKid(lst, 0);
                                    if (flatNodeOp(tup) == SynOp.N_TUPLE && SYNTH_N_CL[tup] == 2)
                                    {
                                        int sExpr = flatKid(tup, 1);
                                        if (flatNodeOp(sExpr) == SynOp.N_BOUND)
                                        {
                                            int vi = st.findVar(flatNodeStr(sExpr));
                                            if (vi >= 0)
                                                finalSockVar = st.vars[vi].dName;
                                        }
                                        else if (flatNodeOp(sExpr) == SynOp.N_APP
                                                && normCtor(flatNodeStr(flatKid(sExpr, 0))) == "Sock")
                                        {
                                            // `timer_tt_keep_1` reconstructs `Sock(..., TCP_Sock(st, cb', ...))`.
                                            int cbP = st.findVar("cb'");
                                            if (cbP >= 0)
                                                st.code ~= "sock.cb = " ~ st.vars[cbP].dName ~ ";\n";
                                        }
                                    }
                                }
                            }
                            commitsSock = true;
                        }
                        else if (fld == "oq")
                        {
                            commitsOq = true;
                        }
                        else if (fld == "iq")
                        {
                            dropsIq = true;
                        }
                    }
                }

                if (commitsSock && finalSockVar != "sock")
                    st.code ~= "sock = " ~ finalSockVar ~ ";\n";
                if (commitsOq)
                {
                    st.code ~= "res.hasSegmentOut = v_enqueued;\n";
                    st.code ~= "if (v_enqueued) res.outQueueDeadline = sock.nowTicks + 1;\n";
                }
                if (dropsIq)
                    st.code ~= "res.dropSegment = true;\n";
                st.code ~= "return true;\n}\n\n";

                totalErrors += st.errors;
                if (firstError.length == 0 && st.firstError.length != 0)
                    firstError = rid ~ ": " ~ st.firstError;
                return st.code;
            }

            ushort ctfeEffectiveInMask(uint r)
            {
                if (!__ctfe)
                    return 0;
                // Check for `NOTIN(..., N_FIELD(st, ...), N_SET(...))` in guards.
                bool hasNotInSt = false;
                ushort excludedMask = 0;
                foreach (g; SYNTH_R_GSTART[r] .. SYNTH_R_GSTART[r] + SYNTH_R_GCOUNT[r])
                {
                    int gn = SYNTH_GUARDS[g];
                    int[128] stack;
                    uint sp = 0;
                    stack[sp++] = gn;
                    while (sp > 0)
                    {
                        int n = stack[--sp];
                        if (n < 0)
                            continue;
                        if (flatNodeOp(n) == SynOp.N_APP && normCtor(flatNodeStr(flatKid(n,
                                0))) == "NOTIN" && SYNTH_N_CL[n] == 3)
                        {
                            int lhs = flatKid(n, 1);
                            int rhs = flatKid(n, 2);
                            if (flatNodeOp(lhs) == SynOp.N_FIELD
                                    && fieldNameOf(flatNodeSym(lhs)) == "st"
                                    && flatNodeOp(rhs) == SynOp.N_SET)
                            {
                                hasNotInSt = true;
                                foreach (k; 0 .. SYNTH_N_CL[rhs])
                                {
                                    int si = stateIndexOf(flatNodeStr(flatKid(rhs, k)));
                                    if (si >= 0)
                                        excludedMask |= cast(ushort)(1 << si);
                                }
                            }
                        }
                        foreach (c; SYNTH_N_CS[n] .. SYNTH_N_CS[n] + SYNTH_N_CL[n])
                            if (sp < stack.length)
                                stack[sp++] = SYNTH_KIDS[c];
                    }
                }
                if (hasNotInSt)
                    return cast(ushort)(0x7FF & ~excludedMask) | cast(ushort) SYNTH_R_INMASK[r];
                return cast(ushort) SYNTH_R_INMASK[r];
            }

            string generateFlatSynthesis(out FlatSynthReport report)
            {
                if (!__ctfe)
                    return "";

                report.targetRules = cast(uint) FLAT_TARGET_RULES.length;
                SynthesizedJumpTable jtCopy = defaultJump;
                report.compilerVerified = verifySynthesizedJumpTable(jtCopy);
                report.sourceOrderPreserved = true;

                int[FLAT_TARGET_RULES.length] ruleIds;
                foreach (i, name; FLAT_TARGET_RULES)
                {
                    int idx = synthRuleIndex(name);
                    ruleIds[i] = idx;
                    if (idx < 0 || SYNTH_R_DISP[idx] != cast(int) DISP_EXECUTABLE
                            || !defaultJump.rules[idx].active
                            || defaultJump.rules[idx].event == RuleEvent.other)
                        report.loweringErrors++;
                }

                // Sort target rule indices in strict source order.
                foreach (i; 0 .. ruleIds.length)
                    foreach (j; i + 1 .. ruleIds.length)
                        if (ruleIds[j] < ruleIds[i])
                        {
                            int tmp = ruleIds[i];
                            ruleIds[i] = ruleIds[j];
                            ruleIds[j] = tmp;
                        }

                string fnCode = "";
                foreach (idx; ruleIds)
                {
                    if (idx >= 0)
                    {
                        fnCode ~= ctfeLowerRuleFn(cast(uint) idx,
                                report.loweringErrors, report.firstError);
                        report.loweredRules++;
                    }
                }

                // Build source-ordered (event, state) flat dispatch table.
                CtfeCell[NUM_TCP_STATES][NUM_RULE_EVENTS] table;
                foreach (idx; ruleIds)
                {
                    if (idx < 0)
                        continue;
                    RuleEvent ev = defaultJump.rules[idx].event;
                    ushort mask = ctfeEffectiveInMask(cast(uint) idx);
                    ushort states = mask == 0 ? cast(ushort) 0x7FF : mask;
                    foreach (s; 0 .. NUM_TCP_STATES)
                    {
                        if ((states & (1 << s)) == 0)
                            continue;
                        table[ev][s].valid = true;
                        if (table[ev][s].candLen < 16)
                            table[ev][s].candRules[table[ev][s].candLen++] = idx;
                    }
                }

                // Conflict-aware verification over every flat cell.
                foreach (evIdx; 0 .. NUM_RULE_EVENTS)
                {
                    foreach (s; 0 .. NUM_TCP_STATES)
                    {
                        auto cell = table[evIdx][s];
                        if (!cell.valid)
                            continue;
                        report.coveredCells++;
                        int prev = -1;
                        bool allTrivial = cell.candLen >= 2;
                        foreach (k; 0 .. cell.candLen)
                        {
                            int rIdx = cell.candRules[k];
                            if (rIdx <= prev)
                                report.sourceOrderPreserved = false;
                            prev = rIdx;
                            if (SYNTH_R_GCOUNT[rIdx] > 0)
                                allTrivial = false;
                        }
                        if (allTrivial)
                            report.unresolvedConflicts++;
                    }
                }

                // Emit flat source-ordered dispatch function.
                string disp = "";
                disp ~= "private FlatTransitionResult flatDispatchGenerated(TcpState st, RuleEvent ev, "
                    ~ "ref FlatSocketState sock, ref const(FlatSegmentIn) segIn, ref FlatSegmentOut segOut)\n{\n";
                disp ~= "    FlatTransitionResult res;\n";
                disp ~= "    res.prevState = st;\n";
                disp ~= "    res.nextState = st;\n";
                disp ~= "    FlatSocketState candSock;\n";
                disp ~= "    FlatSegmentOut candSeg;\n";
                disp ~= "    FlatTransitionResult candRes;\n";
                disp ~= "    switch (ev)\n    {\n";
                foreach (evIdx; 0 .. NUM_RULE_EVENTS)
                {
                    bool anyInEv = false;
                    foreach (s; 0 .. NUM_TCP_STATES)
                        if (table[evIdx][s].valid)
                            anyInEv = true;
                    if (!anyInEv)
                        continue;
                    disp ~= "    case cast(RuleEvent)" ~ ctfeUIntStr(cast(uint) evIdx) ~ ":\n";
                    disp ~= "        switch (st)\n        {\n";
                    foreach (s; 0 .. NUM_TCP_STATES)
                    {
                        auto cell = table[evIdx][s];
                        if (!cell.valid)
                            continue;
                        disp ~= "        case cast(TcpState)" ~ ctfeUIntStr(cast(uint) s) ~ ":\n";
                        disp ~= "            res.candidateCount = " ~ ctfeUIntStr(
                                cell.candLen) ~ ";\n";
                        foreach (k; 0 .. cell.candLen)
                        {
                            int rIdx = cell.candRules[k];
                            string rid = SYNTH_STRS[SYNTH_R_ID[rIdx]];
                            disp ~= "            candSock = sock;\n";
                            disp ~= "            candSeg = FlatSegmentOut.init;\n";
                            disp ~= "            candRes = FlatTransitionResult.init;\n";
                            disp ~= "            candRes.prevState = st;\n";
                            disp ~= "            if (flatRule_" ~ rid
                                ~ "(candSock, segIn, candRes, candSeg))\n";
                            disp ~= "            {\n";
                            disp ~= "                res.matchCount++;\n";
                            disp ~= "                if (!res.matched)\n";
                            disp ~= "                {\n";
                            disp ~= "                    sock = candSock;\n";
                            disp ~= "                    segOut = candSeg;\n";
                            disp ~= "                    res.matched = true;\n";
                            disp ~= "                    res.ruleIndex = " ~ ctfeUIntStr(
                                    cast(uint) rIdx) ~ ";\n";
                            disp ~= "                    res.ruleId = \"" ~ rid ~ "\";\n";
                            disp ~= "                    res.nextState = sock.st;\n";
                            disp ~= "                    res.actionsMask = defaultJump.rules[" ~ ctfeUIntStr(
                                    cast(uint) rIdx) ~ "].actionsMask;\n";
                            disp ~= "                    res.dropSegment = candRes.dropSegment;\n";
                            disp ~= "                    res.closeSocket = candRes.closeSocket;\n";
                            disp ~= "                    res.hasSegmentOut = candRes.hasSegmentOut;\n";
                            disp ~= "                    res.outQueueDeadline = candRes.outQueueDeadline;\n";
                            disp ~= "                    res.routeError = candRes.routeError;\n";
                            disp ~= "                    res.spawnedChild = candRes.spawnedChild;\n";
                            disp ~= "                    res.pawsDropped = candRes.pawsDropped;\n";
                            disp ~= "                    res.ackAdvanced = candRes.ackAdvanced;\n";
                            disp ~= "                    res.prevSndUna = candRes.prevSndUna;\n";
                            disp ~= "                    res.newSndUna = candRes.newSndUna;\n";
                            disp ~= "                    res.finReassembled = candRes.finReassembled;\n";
                            disp ~= "                    res.dataAccepted = candRes.dataAccepted;\n";
                            disp ~= "                    res.dataTrimOffset = candRes.dataTrimOffset;\n";
                            disp ~= "                    res.dataTrimLen = candRes.dataTrimLen;\n";
                            disp ~= "                    res.dataOutOfOrder = candRes.dataOutOfOrder;\n";
                            disp ~= "                    res.timeWaitRefresh = candRes.timeWaitRefresh;\n";
                            disp ~= "                    res.timeWaitReuse = candRes.timeWaitReuse;\n";
                            disp ~= "                }\n";
                            disp ~= "            }\n";
                        }
                        disp ~= "            return res;\n";
                    }
                    disp ~= "        default:\n            return res;\n        }\n";
                }
                disp ~= "    default:\n        return res;\n    }\n}\n";

                report.passed = report.compilerVerified && report.targetRules == FLAT_TARGET_RULES.length
                    && report.loweredRules == FLAT_TARGET_RULES.length
                    && report.loweringErrors == 0 && report.unresolvedConflicts == 0
                    && report.sourceOrderPreserved && report.coveredCells > 0;

                return fnCode ~ disp;
            }
        }

        CtfeGen gen;
        CtfeBundle b;
        b.code = gen.generateFlatSynthesis(b.report);
        return b;
    }
    return CtfeBundle.init;
}

private enum CtfeBundle FLAT_BUNDLE = buildFlatBundle();

/// Verified CTFE synthesis report for `netkraft.meta.flat`.
enum FlatSynthReport flatSynthReport = FLAT_BUNDLE.report;

static assert(flatSynthReport.compilerVerified, "compiler jump table verification failed");
static assert(flatSynthReport.loweringErrors == 0,
        "flat CTFE AST lowering errors: " ~ flatSynthReport.firstError);
static assert(flatSynthReport.loweredRules == FLAT_TARGET_RULES.length,
        "missing lowered target rules");
static assert(flatSynthReport.unresolvedConflicts == 0, "unresolved conflicts in flat dispatch");
static assert(flatSynthReport.sourceOrderPreserved, "source order violated in flat dispatch");
static assert(flatSynthReport.passed, "flat synthesis verification failed");

// Inject CTFE-lowered rule functions and dispatch table under @safe @nogc nothrow.
@safe @nogc nothrow
{

    mixin(FLAT_BUNDLE.code);

    // ---------------------------------------------------------------------------
    // Public flat dispatch entry points
    // ---------------------------------------------------------------------------

    /// Dispatches one `(state, event)` step on caller-owned flat state.
    FlatTransitionResult flatDispatchEvent(ref FlatSocketState sock, RuleEvent ev,
            ref const(FlatSegmentIn) segIn, out FlatSegmentOut segOut)
    {
        segOut = FlatSegmentOut.init;
        return flatDispatchGenerated(sock.st, ev, sock, segIn, segOut);
    }

    /// Evaluates timer expiry events in the pinned `Model.stepTime` order.
    FlatTransitionResult flatTickTimers(ref FlatSocketState sock, out FlatSegmentOut segOut)
    {
        static immutable RuleEvent[8] TIMER_EVENTS = [
            RuleEvent.timer_tt_rexmt, RuleEvent.timer_tt_rexmtsyn,
            RuleEvent.timer_tt_persist, RuleEvent.timer_tt_2msl,
            RuleEvent.timer_tt_delack, RuleEvent.timer_tt_keep,
            RuleEvent.timer_tt_conn_est, RuleEvent.timer_tt_fin_wait_2,
        ];
        FlatSegmentIn emptySeg;
        FlatTransitionResult res;
        segOut = FlatSegmentOut.init;
        foreach (ev; TIMER_EVENTS)
        {
            res = flatDispatchGenerated(sock.st, ev, sock, emptySeg, segOut);
            if (res.matched)
                return res;
        }
        return res;
    }

    /// Dispatches `deliver_in_4` drop check on an inbound segment.
    FlatTransitionResult flatDeliverDrop(ref FlatSocketState sock, ref const(FlatSegmentIn) segIn)
    {
        FlatSegmentOut segOut;
        return flatDispatchGenerated(sock.st, RuleEvent.deliver_in, sock, segIn, segOut);
    }

    /// Dispatches connected / active-open / TIME_WAIT segment delivery through flat rules.
    FlatTransitionResult flatDeliverSegment(ref FlatSocketState sock,
            ref const(FlatSegmentIn) segIn, out FlatSegmentOut segOut)
    {
        segOut = FlatSegmentOut.init;
        return flatDispatchGenerated(sock.st, RuleEvent.deliver_in, sock, segIn, segOut);
    }

    /// Dispatches passive-open SYN in LISTEN (`deliver_in_1`) producing an initialized child state.
    FlatTransitionResult flatDeliverPassiveOpen(ref const(FlatSocketState) listenSock,
            ref const(FlatSegmentIn) segIn, out FlatSocketState childSock, out FlatSegmentOut segOut)
    {
        childSock = listenSock;
        segOut = FlatSegmentOut.init;
        return flatDispatchGenerated(listenSock.st, RuleEvent.deliver_in,
                childSock, segIn, segOut);
    }

    // ---------------------------------------------------------------------------
    // Unit tests
    // ---------------------------------------------------------------------------

    unittest
    {
        static assert(flatSynthReport.passed);
        static assert(flatSynthReport.loweredRules == 12);
        static assert(flatSynthReport.unresolvedConflicts == 0);

        // Quick CTFE-safe runtime smoke test for flatInitSocketState and deliver_in_4.
        FlatSocketState s = flatInitSocketState();
        s.localIfIp = 10;
        s.hasLocalIf = true;
        FlatSegmentIn seg;
        seg.hasSrcIp = false;
        seg.hasDstIp = true;
        seg.dstIp = 10;
        auto res = flatDeliverDrop(s, seg);
        assert(res.matched);
        assert(res.ruleId == "deliver_in_4");
        assert(res.dropSegment);
    }

} // @safe @nogc nothrow
