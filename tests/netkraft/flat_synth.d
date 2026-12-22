/// Equivalence and unit tests for the flat CTFE transition engine
/// (`netkraft.meta.flat`, ticket a0e4e6adfe).
///
/// Compares flat lowered transitions against `netkraft.net.tcp.Model`
/// and `netkraft.net.tcp.model_output` across timer expiries,
/// `deliver_in_4` drops, and `TcpCb` output mutations.
module netkraft.flat_synth;

import netkraft.meta.compiler;
import netkraft.meta.config;
import netkraft.meta.flat;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp;
import netkraft.net.tcp.endpoint : TcpEndpoint;
import netkraft.net.tcp.model_output : ModelSegment, ModelSockState, ModelTimerOutcome,
    modelOutputSegment, modelTick2Msl, modelTickKeep, modelTickPersist, modelTickRexmt;
import netkraft.net.udp.endpoint : UdpEndpoint;
import netkraft.net.wire.checksum : internetChecksum, tcpChecksum;
import netkraft.net.wire.endian : readU16BE, readU32BE, writeU16BE, writeU32BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPPROTO_TCP, IPV4_FLAG_DF,
    IPV4_HLEN_MIN, Ipv4Header, TCP_ACK, TCP_FIN, TCP_HLEN_MIN, TCP_PSH, TCP_RST, TCP_SYN, TCP_URG, TcpHeader,
    parseIpv4Header, parseTcpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;
import netkraft.posix.socket : SocketError, SocketTable, SocketType;

@safe @nogc nothrow:

// ---------------------------------------------------------------------------
// Compile-time synthesis and structural size checks
// ---------------------------------------------------------------------------

static assert(flatSynthReport.passed);
static assert(flatSynthReport.compilerVerified);
static assert(flatSynthReport.loweringErrors == 0);
static assert(flatSynthReport.loweredRules == 12);
static assert(flatSynthReport.unresolvedConflicts == 0);
static assert(flatSynthReport.sourceOrderPreserved);

static assert(FlatSocketState.sizeof < 512);
static assert(FlatSegmentIn.sizeof < 128);
static assert(FlatTransitionResult.sizeof < 128);

// ---------------------------------------------------------------------------
// Test helpers: project FlatSocketState into Model and assert equivalence
// ---------------------------------------------------------------------------

private Value mkIpOpt(ref Model m, bool present, uint ip) @trusted @nogc nothrow
{
    if (!present)
        return m.none();
    Value[1] a = [m.mkNum(ip)];
    return m.some(m.mkCtor("IP", null, a[]));
}

private Value mkPortOpt(ref Model m, bool present, ushort port) @trusted @nogc nothrow
{
    if (!present)
        return m.none();
    Value[1] a = [m.mkNum(port)];
    return m.some(m.mkCtor("Port", null, a[]));
}

private Value mkUnitTimerVal(ref Model m, ref const(UnitTimer) t) @trusted @nogc nothrow
{
    if (!t.armed)
        return m.none();
    Value[2] ta = [m.mkAtom("unit"), m.mkNum(t.deadline)];
    return m.some(m.mkCtor("Timed", null, ta[]));
}

private Value mkRexmtTimerVal(ref Model m, ref const(RexmtTimer) t) @trusted @nogc nothrow
{
    if (!t.armed)
        return m.none();
    string modeStr = t.mode == RexmtMode.RexmtSyn
        ? "RexmtSyn" : (t.mode == RexmtMode.Rexmt ? "Rexmt" : "Persist");
    Value[2] payload = [m.mkAtom(modeStr), m.mkNum(t.shift)];
    Value[2] ta = [m.mkList(payload[]), m.mkNum(t.deadline)];
    return m.some(m.mkCtor("Timed", null, ta[]));
}

private Value mkSoftErrorOpt(ref Model m, SoftError e) @trusted @nogc nothrow
{
    if (e == SoftError.none)
        return m.none();
    string name = "ETIMEDOUT";
    if (e == SoftError.ECONNRESET)
        name = "ECONNRESET";
    else if (e == SoftError.EADDRNOTAVAIL)
        name = "EADDRNOTAVAIL";
    else if (e == SoftError.ENOBUFS)
        name = "ENOBUFS";
    return m.some(m.mkAtom(name));
}

private string tcpStateAtomName(TcpState s) pure @nogc nothrow
{
    final switch (s)
    {
    case TcpState.CLOSED:
        return "CLOSED";
    case TcpState.LISTEN:
        return "LISTEN";
    case TcpState.SYN_SENT:
        return "SYN_SENT";
    case TcpState.SYN_RECEIVED:
        return "SYN_RECEIVED";
    case TcpState.ESTABLISHED:
        return "ESTABLISHED";
    case TcpState.CLOSE_WAIT:
        return "CLOSE_WAIT";
    case TcpState.FIN_WAIT_1:
        return "FIN_WAIT_1";
    case TcpState.CLOSING:
        return "CLOSING";
    case TcpState.LAST_ACK:
        return "LAST_ACK";
    case TcpState.FIN_WAIT_2:
        return "FIN_WAIT_2";
    case TcpState.TIME_WAIT:
        return "TIME_WAIT";
    }
}

private void setupModelFromFlat(ref Model m, ref const(FlatSocketState) s) @trusted @nogc nothrow
{
    m.setup("FreeBSD_4_6_RELEASE");
    m.privs = "Unprivileged";
    m.allowForall = true;
    m.allowExists = true;
    m.allowNondet = true;
    m.now = s.nowTicks;
    m.fields[HostField.ticks] = m.mkNum(s.nowTicks);

    Value cb = m.initialCb();
    cb = m.recSet(cb, "tt_rexmt", mkRexmtTimerVal(m, s.cb.tt_rexmt));
    cb = m.recSet(cb, "tt_keep", mkUnitTimerVal(m, s.cb.tt_keep));
    cb = m.recSet(cb, "tt_2msl", mkUnitTimerVal(m, s.cb.tt_2msl));
    cb = m.recSet(cb, "tt_delack", mkUnitTimerVal(m, s.cb.tt_delack));
    cb = m.recSet(cb, "tt_conn_est", mkUnitTimerVal(m, s.cb.tt_conn_est));
    cb = m.recSet(cb, "tt_fin_wait_2", mkUnitTimerVal(m, s.cb.tt_fin_wait_2));
    cb = m.recSet(cb, "t_idletime", m.mkNum(s.cb.t_idletime));
    cb = m.recSet(cb, "tf_needfin", m.mkBool(s.cb.tf_needfin));
    cb = m.recSet(cb, "tf_shouldacknow", m.mkBool(s.cb.tf_shouldacknow));
    cb = m.recSet(cb, "bsd_cantconnect", m.mkBool(s.cb.bsd_cantconnect));
    cb = m.recSet(cb, "snd_una", m.mkNum(s.cb.snd_una.raw));
    cb = m.recSet(cb, "snd_max", m.mkNum(s.cb.snd_max.raw));
    cb = m.recSet(cb, "snd_nxt", m.mkNum(s.cb.snd_nxt.raw));
    cb = m.recSet(cb, "snd_wl1", m.mkNum(s.cb.snd_wl1.raw));
    cb = m.recSet(cb, "snd_wl2", m.mkNum(s.cb.snd_wl2.raw));
    cb = m.recSet(cb, "iss", m.mkNum(s.cb.iss.raw));
    cb = m.recSet(cb, "snd_wnd", m.mkNum(s.cb.snd_wnd));
    cb = m.recSet(cb, "snd_cwnd", m.mkNum(s.cb.snd_cwnd));
    cb = m.recSet(cb, "snd_ssthresh", m.mkNum(s.cb.snd_ssthresh));
    cb = m.recSet(cb, "rcv_wnd", m.mkNum(s.cb.rcv_wnd));
    cb = m.recSet(cb, "tf_rxwin0sent", m.mkBool(s.cb.tf_rxwin0sent));
    cb = m.recSet(cb, "rcv_nxt", m.mkNum(s.cb.rcv_nxt.raw));
    cb = m.recSet(cb, "rcv_up", m.mkNum(s.cb.rcv_up.raw));
    cb = m.recSet(cb, "irs", m.mkNum(s.cb.irs.raw));
    cb = m.recSet(cb, "rcv_adv", m.mkNum(s.cb.rcv_adv.raw));
    cb = m.recSet(cb, "last_ack_sent", m.mkNum(s.cb.last_ack_sent.raw));
    cb = m.recSet(cb, "t_maxseg", m.mkNum(s.cb.t_maxseg));
    if (s.cb.t_advmss.present)
        cb = m.recSet(cb, "t_advmss", m.some(m.mkNum(s.cb.t_advmss.value)));
    if (s.cb.request_r_scale.present)
        cb = m.recSet(cb, "request_r_scale", m.some(m.mkNum(s.cb.request_r_scale.value)));
    cb = m.recSet(cb, "tf_doing_ws", m.mkBool(s.cb.tf_doing_ws));
    cb = m.recSet(cb, "snd_scale", m.mkNum(s.cb.snd_scale));
    cb = m.recSet(cb, "rcv_scale", m.mkNum(s.cb.rcv_scale));
    cb = m.recSet(cb, "tf_doing_tstmp", m.mkBool(s.cb.tf_doing_tstmp));
    cb = m.recSet(cb, "tf_req_tstmp", m.mkBool(s.cb.tf_req_tstmp));
    cb = m.recSet(cb, "t_dupacks", m.mkNum(s.cb.t_dupacks));
    cb = m.recSet(cb, "snd_cwnd_prev", m.mkNum(s.cb.snd_cwnd_prev));
    cb = m.recSet(cb, "snd_ssthresh_prev", m.mkNum(s.cb.snd_ssthresh_prev));
    cb = m.recSet(cb, "snd_recover", m.mkNum(s.cb.snd_recover.raw));
    cb = m.recSet(cb, "t_softerror", mkSoftErrorOpt(m, s.cb.t_softerror));

    Value ri = m.recGet(cb, "t_rttinf");
    ri = m.recSet(ri, "t_rttupdated", m.mkNum(s.cb.t_rttinf.t_rttupdated));
    ri = m.recSet(ri, "tf_srtt_valid", m.mkBool(s.cb.t_rttinf.tf_srtt_valid));
    ri = m.recSet(ri, "t_srtt", m.mkNum(s.cb.t_rttinf.t_srtt));
    ri = m.recSet(ri, "t_rttvar", m.mkNum(s.cb.t_rttinf.t_rttvar));
    ri = m.recSet(ri, "t_rttmin", m.mkNum(s.cb.t_rttinf.t_rttmin));
    ri = m.recSet(ri, "t_lastrtt", m.mkNum(s.cb.t_rttinf.t_lastrtt));
    ri = m.recSet(ri, "t_lastshift", m.mkNum(s.cb.t_rttinf.t_lastshift));
    ri = m.recSet(ri, "t_wassyn", m.mkBool(s.cb.t_rttinf.t_wassyn));
    cb = m.recSet(cb, "t_rttinf", ri);

    Value sndqV = m.mkOctets(s.sndq, s.sndq2);
    Value rcvqV = m.mkZeroOctets(s.rcvqLen);
    Value sfv = m.sfDefault(m.mkAtom("FreeBSD_4_6_RELEASE"), m.mkAtom("SOCK_STREAM"));

    Value[8] tcpArgs = [
        m.mkAtom(tcpStateAtomName(s.st)), cb, m.none(), sndqV, m.none(), rcvqV,
        m.none(), m.mkAtom("NO_OOBDATA")
    ];
    int[8] tcpIds = [
        strId("st"), strId("cb"), strId("lis"), strId("sndq"), strId("sndurp"),
        strId("rcvq"), strId("rcvurp"), strId("iobc")
    ];
    Value tcpSock = m.mkCtor("TCP_Sock", tcpIds[], tcpArgs[]);

    Value[1] prA = [tcpSock];
    Value[1] fidA = [m.mkNum(0)];
    Value[10] sockArgs = [
        m.some(m.mkCtor("FID", null, fidA[])), sfv,
        mkIpOpt(m, s.hasLocalIp, s.localIp),
        mkPortOpt(m, s.hasLocalPort, s.localPort),
        mkIpOpt(m, s.hasPeerIp, s.peerIp), mkPortOpt(m, s.hasPeerPort,
                s.peerPort), mkSoftErrorOpt(m, s.error),
        m.mkBool(s.cantsndmore), m.mkBool(s.cantrcvmore),
        m.mkCtor("TCP_PROTO", null, prA[])
    ];
    int[10] sockIds = [
        strId("fid"), strId("sf"), strId("is1"), strId("ps1"), strId("is2"),
        strId("ps2"), strId("es"), strId("cantsndmore"), strId("cantrcvmore"),
        strId("pr")
    ];
    Value sock = m.mkCtor("Sock", sockIds[], sockArgs[]);
    Value[1] sidA = [m.mkNum(0)];
    Value[2] skv = [m.mkCtor("SID", null, sidA[]), sock];
    m.fields[HostField.socks] = m.mkCtor("FMap", null, skv[]);

    if (s.hasLocalIf)
    {
        Value[1] ipA = [m.mkNum(s.localIfIp)];
        Value ipV = m.mkCtor("IP", null, ipA[]);
        Value[1] ipa = [ipV];
        Value[1] nmA = [m.mkNum(s.localNetmask)];
        Value[4] ifv = [
            m.mkList(ipa[]), m.mkCtor("NETMASK", null, nmA[]), ipV,
            m.mkBool(s.ifUp)
        ];
        int[4] ifIds = [
            strId("ipset"), strId("netmask"), strId("primary"), strId("up")
        ];
        Value[1] ethA = [m.mkNum(0)];
        Value[2] ifkv = [
            m.mkCtor("ETH", null, ethA[]), m.mkCtor("", ifIds[], ifv[])
        ];
        m.fields[HostField.ifds] = m.mkCtor("FMap", null, ifkv[]);
    }

    if (s.hasRoute && s.hasPeerIp)
    {
        Value[1] pIpA = [m.mkNum(s.peerIp)];
        Value[1] fNmA = [m.mkNum(0xFFFF_FFFFu)];
        Value[1] ethA = [m.mkNum(0)];
        Value[3] rtv = [
            m.mkCtor("IP", null, pIpA[]), m.mkCtor("NETMASK", null, fNmA[]),
            m.mkCtor("ETH", null, ethA[])
        ];
        int[3] rtIds = [
            strId("destination_ip"), strId("destination_netmask"), strId("ifid")
        ];
        Value[1] rtr = [m.mkCtor("", rtIds[], rtv[])];
        m.fields[HostField.rttab] = m.mkList(rtr[]);
    }
    else
    {
        m.fields[HostField.rttab] = m.mkList(null);
    }
}

private void assertModelSocketMatchesFlat(ref Model m, ref const(FlatSocketState) s) @trusted @nogc nothrow
{
    Value socksM = m.fields[HostField.socks];
    assert(socksM.seqLen == 2);
    Value mSock = m.mapVal(socksM, 0);
    int mState = sockTcpState(&m, mSock);
    assert(mState == cast(int) s.st);

    assert((m.recGet(mSock, "cantrcvmore").kind == Value.Kind.true_) == s.cantrcvmore);
    assert((m.recGet(mSock, "cantsndmore").kind == Value.Kind.true_) == s.cantsndmore);
    assert(m.isNoneOpt(m.recGet(mSock, "is1")) == !s.hasLocalIp);
    assert(m.isNoneOpt(m.recGet(mSock, "ps1")) == !s.hasLocalPort);

    Value mCb = m.cbOf(mSock);
    assert(mCb.kind != Value.Kind.unknown);
    assert((m.recGet(mCb, "bsd_cantconnect").kind == Value.Kind.true_) == s.cb.bsd_cantconnect);
    assert(m.recGet(mCb, "snd_una").num == s.cb.snd_una.raw);
    assert(m.recGet(mCb, "snd_max").num == s.cb.snd_max.raw);
    assert(m.recGet(mCb, "snd_nxt").num == s.cb.snd_nxt.raw);
    assert(m.recGet(mCb, "snd_cwnd").num == s.cb.snd_cwnd);
    assert(m.recGet(mCb, "snd_ssthresh").num == s.cb.snd_ssthresh);
    assert(m.recGet(mCb, "rcv_nxt").num == s.cb.rcv_nxt.raw);
    assert(m.recGet(mCb, "rcv_adv").num == s.cb.rcv_adv.raw);
    assert(m.recGet(mCb, "rcv_wnd").num == s.cb.rcv_wnd);
    assert(m.recGet(mCb, "last_ack_sent").num == s.cb.last_ack_sent.raw);
    assert((m.recGet(mCb, "tf_rxwin0sent").kind == Value.Kind.true_) == s.cb.tf_rxwin0sent);
    assert((m.recGet(mCb, "tf_shouldacknow").kind == Value.Kind.true_) == s.cb.tf_shouldacknow);

    assert(m.isNoneOpt(m.recGet(mCb, "tt_2msl")) == !s.cb.tt_2msl.armed);
    if (s.cb.tt_2msl.armed)
        assert(m.it.pool[m.it.pool[m.recGet(mCb, "tt_2msl").seqStart].seqStart + 1].num
                == s.cb.tt_2msl.deadline);

    assert(m.isNoneOpt(m.recGet(mCb, "tt_delack")) == !s.cb.tt_delack.armed);
    assert(m.isNoneOpt(m.recGet(mCb, "tt_keep")) == !s.cb.tt_keep.armed);
    if (s.cb.tt_keep.armed)
        assert(m.it.pool[m.it.pool[m.recGet(mCb, "tt_keep").seqStart].seqStart + 1].num
                == s.cb.tt_keep.deadline);

    assert(m.isNoneOpt(m.recGet(mCb, "tt_rexmt")) == !s.cb.tt_rexmt.armed);
    if (s.cb.tt_rexmt.armed)
    {
        Value tm = m.it.pool[m.recGet(mCb, "tt_rexmt").seqStart];
        assert(m.it.pool[tm.seqStart + 1].num == s.cb.tt_rexmt.deadline);
    }
    assert(m.isNoneOpt(m.recGet(mCb, "tt_conn_est")) == !s.cb.tt_conn_est.armed);
    assert(m.isNoneOpt(m.recGet(mCb, "tt_fin_wait_2")) == !s.cb.tt_fin_wait_2.armed);
}

private void assertModelOqHeadMatchesFlat(ref Model m, ref const(FlatSegmentOut) segOut) @trusted @nogc nothrow
{
    Value oq = m.fields[HostField.oq];
    assert(oq.seqLen == 1);
    Value timed = m.it.pool[oq.seqStart];
    Value msg = m.it.pool[timed.seqStart];
    assert(msg.kind == Value.Kind.ctor && msg.text == "TCP" && msg.seqLen == 1);
    Value segV = m.it.pool[msg.seqStart];
    assert(m.recGet(segV, "seq").num == segOut.seq);
    assert(m.recGet(segV, "ack").num == segOut.ack);
    assert(m.recGet(segV, "win").num == segOut.win);
    assert((m.recGet(segV, "ACK").kind == Value.Kind.true_) == ((segOut.flags & TCP_ACK) != 0));
    assert((m.recGet(segV, "FIN").kind == Value.Kind.true_) == ((segOut.flags & TCP_FIN) != 0));
    assert((m.recGet(segV, "PSH").kind == Value.Kind.true_) == ((segOut.flags & TCP_PSH) != 0));
    assert((m.recGet(segV, "RST").kind == Value.Kind.true_) == ((segOut.flags & TCP_RST) != 0));
    assert((m.recGet(segV, "SYN").kind == Value.Kind.true_) == ((segOut.flags & TCP_SYN) != 0));
    assert((m.recGet(segV, "URG").kind == Value.Kind.true_) == ((segOut.flags & TCP_URG) != 0));
    Value dataV = m.recGet(segV, "data");
    assert(dataV.seqLen == segOut.dataLen);
    foreach (k; 0 .. segOut.dataLen)
        assert(m.it.pool[dataV.seqStart + k].num == segOut.data[k]);
}

private bool modelStepTime(ref Model m, ulong t) @trusted @nogc nothrow
{
    return stepTime(&m, t);
}

private bool modelDeliverStep(ref Model m) @trusted @nogc nothrow
{
    return deliverStep(&m);
}

// ---------------------------------------------------------------------------
// Tests: Model equivalence and flat transition coverage
// ---------------------------------------------------------------------------

@("timer_tt_2msl_1 matches Model outcome")
unittest
{
    FlatSocketState s = flatInitSocketState();
    s.st = TcpState.TIME_WAIT;
    s.hasLocalIp = true;
    s.localIp = 10;
    s.hasLocalPort = true;
    s.localPort = 2000;
    s.cb.tt_2msl.arm(300);

    // Tick 299: not expired yet in either engine.
    s.nowTicks = 299;
    Model mEarly;
    setupModelFromFlat(mEarly, s);
    assert(!modelStepTime(mEarly, 299));
    FlatSegmentOut earlySeg;
    auto earlyRes = flatTickTimers(s, earlySeg);
    assert(!earlyRes.matched);

    // Tick 300: expires and closes socket in both engines.
    s.nowTicks = 300;
    Model m;
    setupModelFromFlat(m, s);
    assert(modelStepTime(m, 300));
    assert(m.ruleId == "timer_tt_2msl_1");

    FlatSegmentOut segOut;
    auto res = flatTickTimers(s, segOut);
    assert(res.matched);
    assert(res.ruleId == "timer_tt_2msl_1");
    assert(res.prevState == TcpState.TIME_WAIT);
    assert(res.nextState == TcpState.CLOSED);
    assert(res.closeSocket);
    assert(!res.hasSegmentOut);

    assertModelSocketMatchesFlat(m, s);
    assert(m.fields[HostField.oq].seqLen == 0);
}

@("timer_tt_delack_1 matches Model outcome for pure ACK and payload flush")
unittest
{
    // Case 1: pure delayed ACK at tick 0 (matches timer_delack.trace).
    FlatSocketState s = flatInitSocketState();
    s.st = TcpState.ESTABLISHED;
    s.hasLocalIp = true;
    s.localIp = 10;
    s.hasLocalPort = true;
    s.localPort = 2000;
    s.hasPeerIp = true;
    s.peerIp = 9;
    s.hasPeerPort = true;
    s.peerPort = 80;
    s.localIfIp = 10;
    s.cb.iss = SeqLocal(1000);
    s.cb.snd_una = SeqLocal(1001);
    s.cb.snd_max = SeqLocal(1001);
    s.cb.snd_nxt = SeqLocal(1001);
    s.cb.snd_wl1 = SeqForeign(1);
    s.cb.snd_wl2 = SeqLocal(1001);
    s.cb.snd_wnd = 57_344;
    s.cb.rcv_nxt = SeqForeign(3);
    s.cb.rcv_up = SeqForeign(1);
    s.cb.rcv_adv = SeqForeign(57_345);
    s.cb.rcv_wnd = 57_342;
    s.cb.last_ack_sent = SeqForeign(1);
    s.cb.t_rttinf.tf_srtt_valid = true;
    s.cb.t_rttinf.t_srtt = 0;
    s.cb.t_rttinf.t_rttupdated = 1;
    s.rcvqLen = 2;
    s.cb.tt_delack.arm(0);
    s.cb.tt_keep.arm(7200);
    s.nowTicks = 0;

    Model m;
    setupModelFromFlat(m, s);
    assert(modelStepTime(m, 0));
    assert(m.ruleId == "timer_tt_delack_1");

    FlatSegmentOut segOut;
    auto res = flatTickTimers(s, segOut);
    assert(res.matched);
    assert(res.ruleId == "timer_tt_delack_1");
    assert(res.hasSegmentOut);
    assert(!s.cb.tt_delack.armed);
    assert(s.cb.last_ack_sent == SeqForeign(3));
    assert(segOut.seq == 1001 && segOut.ack == 3 && segOut.win == 57_342);
    assert(segOut.flags == TCP_ACK && segOut.dataLen == 0);
    assertModelSocketMatchesFlat(m, s);
    assertModelOqHeadMatchesFlat(m, segOut);

    // Case 2: queued payload flushes on delayed ACK expiry and arms tt_rexmt.
    static immutable ubyte[5] PAYLOAD = ['h', 'e', 'l', 'l', 'o'];
    FlatSocketState s2 = flatInitSocketState();
    s2.st = TcpState.ESTABLISHED;
    s2.hasLocalIp = true;
    s2.localIp = 10;
    s2.hasLocalPort = true;
    s2.localPort = 2000;
    s2.hasPeerIp = true;
    s2.peerIp = 9;
    s2.hasPeerPort = true;
    s2.peerPort = 80;
    s2.localIfIp = 10;
    s2.cb.iss = SeqLocal(1000);
    s2.cb.snd_una = SeqLocal(1001);
    s2.cb.snd_max = SeqLocal(1001);
    s2.cb.snd_nxt = SeqLocal(1001);
    s2.cb.snd_wnd = 4096;
    s2.cb.rcv_nxt = SeqForeign(10);
    s2.cb.rcv_adv = SeqForeign(57_354);
    s2.cb.rcv_wnd = 57_344;
    s2.sndq = PAYLOAD[];
    s2.cb.tt_delack.arm(5);
    s2.nowTicks = 5;

    Model m2;
    setupModelFromFlat(m2, s2);
    assert(modelStepTime(m2, 5));
    assert(m2.ruleId == "timer_tt_delack_1");

    FlatSegmentOut segOut2;
    auto res2 = flatTickTimers(s2, segOut2);
    assert(res2.matched);
    assert(res2.ruleId == "timer_tt_delack_1");
    assert(res2.hasSegmentOut);
    assert(s2.cb.snd_nxt == SeqLocal(1006));
    assert(s2.cb.snd_max == SeqLocal(1006));
    assert(s2.cb.tt_rexmt.armed && s2.cb.tt_rexmt.mode == RexmtMode.Rexmt);
    assert(segOut2.flags == (TCP_ACK | TCP_PSH));
    assert(segOut2.dataLen == 5);
    assert(segOut2.data[0 .. 5] == PAYLOAD[]);
    assertModelSocketMatchesFlat(m2, s2);
    assertModelOqHeadMatchesFlat(m2, segOut2);
}

@("timer_tt_keep_1 matches Model outcome")
unittest
{
    FlatSocketState s = flatInitSocketState();
    s.st = TcpState.ESTABLISHED;
    s.hasLocalIp = true;
    s.localIp = 10;
    s.hasLocalPort = true;
    s.localPort = 2000;
    s.hasPeerIp = true;
    s.peerIp = 9;
    s.hasPeerPort = true;
    s.peerPort = 80;
    s.localIfIp = 10;
    s.cb.iss = SeqLocal(1000);
    s.cb.snd_una = SeqLocal(1001);
    s.cb.snd_max = SeqLocal(1001);
    s.cb.snd_nxt = SeqLocal(1001);
    s.cb.rcv_nxt = SeqForeign(3);
    s.cb.rcv_adv = SeqForeign(57_345);
    s.cb.rcv_wnd = 57_342;
    s.cb.last_ack_sent = SeqForeign(3);
    s.cb.tt_keep.arm(7200);
    s.nowTicks = 7200;

    // Bind the Model's witness values for timer_tt_keep_1.
    Model m;
    setupModelFromFlat(m, s);
    uint env0 = m.it.envLen;
    Value[1] i1A = [m.mkNum(9)];
    Value[1] i2A = [m.mkNum(10)];
    Value[1] p1A = [m.mkNum(80)];
    Value[1] p2A = [m.mkNum(2000)];
    int[18] snm = [
        strId("is1"), strId("is2"), strId("ps1"), strId("ps2"), strId("seq"),
        strId("ack"), strId("URG"), strId("ACK"), strId("PSH"), strId("RST"),
        strId("SYN"), strId("FIN"), strId("win"), strId("ws"), strId("urp"),
        strId("mss"), strId("tcpSegment_ts"), strId("data")
    ];
    Value[18] sv = [
        m.some(m.mkCtor("IP", null, i1A[])), m.some(m.mkCtor("IP", null,
                i2A[])), m.some(m.mkCtor("Port", null, p1A[])),
        m.some(m.mkCtor("Port", null, p2A[])), m.mkNum(1000), m.mkNum(3),
        Value.fls(), Value.tru(), Value.fls(), Value.fls(), Value.fls(),
        Value.fls(), m.mkNum(57_342), m.none(), m.mkNum(0), m.none(), m.none(),
        m.mkList(null)
    ];
    m.bindVar("win_", m.mkNum(57_342));
    m.bindVar("ts", m.none());
    m.bindVar("seg", m.mkCtor("", snm[], sv[]));
    assert(modelStepTime(m, 7200));
    m.it.unbindTo(env0);
    assert(m.ruleId == "timer_tt_keep_1");

    FlatSegmentOut segOut;
    auto res = flatTickTimers(s, segOut);
    assert(res.matched);
    assert(res.ruleId == "timer_tt_keep_1");
    assert(res.hasSegmentOut);
    assert(s.cb.tt_keep.armed && s.cb.tt_keep.deadline == 75);
    assert(s.cb.last_ack_sent == SeqForeign(3));
    assert(segOut.seq == 1000);
    assert(segOut.ack == 3);
    assert(segOut.flags == TCP_ACK);
    assert(segOut.win == 57_342);
    assert(segOut.dataLen == 0);
    assertModelSocketMatchesFlat(m, s);
    assertModelOqHeadMatchesFlat(m, segOut);
}

@("timer_tt_rexmtsyn_1 matches Model outcome on exhaustion and backs off on retry")
unittest
{
    // Exhausted SYN retransmit branch (matches rexmtsyn_exhausted.trace).
    FlatSocketState s = flatInitSocketState();
    s.st = TcpState.SYN_SENT;
    s.hasLocalIp = true;
    s.localIp = 10;
    s.hasLocalPort = true;
    s.localPort = 2000;
    s.cb.t_rttinf.t_lastshift = 11;
    s.cb.tt_rexmt.arm(RexmtMode.RexmtSyn, 11, 90);
    s.nowTicks = 90;

    Model m;
    setupModelFromFlat(m, s);
    uint env0 = m.it.envLen;
    m.bindVar("shift", m.mkNum(11));
    m.bindVar("d", m.mkNum(90));
    m.bindVar("oq'", m.mkList(null));
    assert(modelStepTime(m, 90));
    m.it.unbindTo(env0);
    assert(m.ruleId == "timer_tt_rexmtsyn_1");

    FlatSegmentOut segOut;
    auto res = flatTickTimers(s, segOut);
    assert(res.matched);
    assert(res.ruleId == "timer_tt_rexmtsyn_1");
    assert(res.nextState == TcpState.CLOSED);
    assert(res.closeSocket);
    assert(!res.hasSegmentOut);
    assert(s.error == SoftError.ETIMEDOUT);
    assert(s.cb.bsd_cantconnect);
    assertModelSocketMatchesFlat(m, s);

    // Non-exhausted SYN retransmit at shift 2 -> shift 3 disables options on BSD.
    FlatSocketState s2 = flatInitSocketState();
    s2.st = TcpState.SYN_SENT;
    s2.hasLocalIp = true;
    s2.localIp = 10;
    s2.hasLocalPort = true;
    s2.localPort = 2000;
    s2.hasPeerIp = true;
    s2.peerIp = 9;
    s2.hasPeerPort = true;
    s2.peerPort = 80;
    s2.localIfIp = 10;
    s2.cb.iss = SeqLocal(1000);
    s2.cb.snd_una = SeqLocal(1000);
    s2.cb.snd_nxt = SeqLocal(1001);
    s2.cb.snd_max = SeqLocal(1001);
    s2.cb.rcv_wnd = 57_344;
    s2.cb.t_advmss = OptNat.some(1460);
    s2.cb.request_r_scale = OptNat.some(4);
    s2.cb.tf_req_tstmp = true;
    s2.cb.t_rttinf.tf_srtt_valid = true;
    s2.cb.t_rttinf.t_srtt = 4;
    s2.cb.tt_rexmt.arm(RexmtMode.RexmtSyn, 2, 10);
    s2.nowTicks = 10;

    FlatSegmentOut synSeg;
    auto res2 = flatTickTimers(s2, synSeg);
    assert(res2.matched);
    assert(res2.ruleId == "timer_tt_rexmtsyn_1");
    assert(res2.nextState == TcpState.SYN_SENT);
    assert(res2.hasSegmentOut);
    assert(s2.cb.tt_rexmt.armed && s2.cb.tt_rexmt.mode == RexmtMode.RexmtSyn);
    assert(s2.cb.tt_rexmt.shift == 3);
    assert(s2.cb.t_rttinf.t_lastshift == 3);
    assert(s2.cb.t_rttinf.t_wassyn);
    assert(!s2.cb.tf_req_tstmp);
    assert(!s2.cb.request_r_scale.present);
    assert(s2.cb.snd_cwnd == s2.cb.t_maxseg);
    assert(synSeg.flags == TCP_SYN);
    assert(synSeg.seq == 1000);
    assert(!synSeg.hasTs && !synSeg.hasWs);
    assert(synSeg.hasMss && synSeg.mss == 1460);
}

@("timer_tt_rexmt_1, timer_tt_persist_1, and timer_tt_conn_est_1 dispatch cleanly")
unittest
{
    // 1. timer_tt_rexmt_1 in ESTABLISHED retransmits unacked payload.
    static immutable ubyte[4] DATA = [1, 2, 3, 4];
    FlatSocketState s = flatInitSocketState();
    s.st = TcpState.ESTABLISHED;
    s.hasLocalIp = true;
    s.localIp = 10;
    s.hasLocalPort = true;
    s.localPort = 2000;
    s.hasPeerIp = true;
    s.peerIp = 9;
    s.hasPeerPort = true;
    s.peerPort = 80;
    s.localIfIp = 10;
    s.cb.iss = SeqLocal(1000);
    s.cb.snd_una = SeqLocal(1001);
    s.cb.snd_nxt = SeqLocal(1005);
    s.cb.snd_max = SeqLocal(1005);
    s.cb.snd_wnd = 4096;
    s.cb.rcv_nxt = SeqForeign(1);
    s.cb.rcv_adv = SeqForeign(57_345);
    s.cb.rcv_wnd = 57_344;
    s.sndq = DATA[];
    s.cb.t_rttinf.tf_srtt_valid = true;
    s.cb.t_rttinf.t_srtt = 4;
    s.cb.tt_rexmt.arm(RexmtMode.Rexmt, 0, 20);
    s.nowTicks = 20;

    FlatSegmentOut rexSeg;
    auto r1 = flatTickTimers(s, rexSeg);
    assert(r1.matched && r1.ruleId == "timer_tt_rexmt_1");
    assert(r1.hasSegmentOut);
    assert(s.cb.tt_rexmt.armed && s.cb.tt_rexmt.mode == RexmtMode.Rexmt && s.cb.tt_rexmt.shift == 1);
    assert(s.cb.snd_recover == SeqLocal(1005));
    assert(s.cb.snd_cwnd == s.cb.t_maxseg);
    assert(s.cb.snd_cwnd_prev == TCP_INITIAL_CWND);
    assert(rexSeg.seq == 1001 && rexSeg.dataLen == 4 && rexSeg.data[0 .. 4] == DATA[]);

    // 2. timer_tt_persist_1 probes a zero send window with 1 byte.
    FlatSocketState sp = flatInitSocketState();
    sp.st = TcpState.ESTABLISHED;
    sp.hasLocalIp = true;
    sp.localIp = 10;
    sp.hasLocalPort = true;
    sp.localPort = 2000;
    sp.hasPeerIp = true;
    sp.peerIp = 9;
    sp.hasPeerPort = true;
    sp.peerPort = 80;
    sp.localIfIp = 10;
    sp.cb.iss = SeqLocal(1000);
    sp.cb.snd_una = SeqLocal(1001);
    sp.cb.snd_nxt = SeqLocal(1001);
    sp.cb.snd_max = SeqLocal(1001);
    sp.cb.snd_wnd = 0;
    sp.cb.rcv_nxt = SeqForeign(1);
    sp.cb.rcv_adv = SeqForeign(57_345);
    sp.cb.rcv_wnd = 57_344;
    sp.sndq = DATA[];
    sp.cb.tt_rexmt.arm(RexmtMode.Persist, 0, 10);
    sp.nowTicks = 10;

    FlatSegmentOut perSeg;
    auto r2 = flatTickTimers(sp, perSeg);
    assert(r2.matched && r2.ruleId == "timer_tt_persist_1");
    assert(r2.hasSegmentOut);
    assert(sp.cb.tt_rexmt.armed && sp.cb.tt_rexmt.mode == RexmtMode.Persist);
    assert(sp.cb.tt_rexmt.shift == 1 && sp.cb.tt_rexmt.deadline == 70);
    assert(perSeg.dataLen == 1 && perSeg.data[0] == 1);
    assert(sp.cb.snd_nxt == SeqLocal(1002));

    // 3. timer_tt_conn_est_1 matches Model outcome (handshake_timeout.trace).
    FlatSocketState sc = flatInitSocketState();
    sc.st = TcpState.SYN_SENT;
    sc.cb.tt_conn_est.arm(90);
    sc.nowTicks = 90;

    Model mc;
    setupModelFromFlat(mc, sc);
    assert(modelStepTime(mc, 90));
    assert(mc.ruleId == "timer_tt_conn_est_1");

    FlatSegmentOut cSeg;
    auto r3 = flatTickTimers(sc, cSeg);
    assert(r3.matched && r3.ruleId == "timer_tt_conn_est_1");
    assert(sc.st == TcpState.CLOSED && sc.error == SoftError.ETIMEDOUT);
    assertModelSocketMatchesFlat(mc, sc);
}

@("deliver_in_4 matches Model outcome for martian and valid segments")
unittest
{
    FlatSocketState s = flatInitSocketState();
    s.st = TcpState.LISTEN;
    s.localIfIp = 10;
    s.hasLocalIf = true;

    // Case A: martian source (is1 = None, is2 = 10) -> dropped by deliver_in_4.
    FlatSegmentIn martian;
    martian.hasSrcIp = false;
    martian.hasDstIp = true;
    martian.dstIp = 10;

    Model m;
    setupModelFromFlat(m, s);
    Value[1] ip10 = [m.mkNum(10)];
    Value[2] ifFe = [m.mkCtor("IP", null, ip10[]), m.none()];
    m.fields[HostField.ifds] = m.mkCtor("FMap", null, ifFe[]);
    Value[1] dstA = [m.mkNum(10)];
    Value[2] segFields = [m.none(), m.some(m.mkCtor("IP", null, dstA[]))];
    int[2] segIds = [strId("is1"), strId("is2")];
    Value[1] tcpW = [m.mkCtor("", segIds[], segFields[])];
    Value[2] iqEntry = [m.mkCtor("TCP", null, tcpW[]), m.mkAtom("sched_timer")];
    Value[1] iqList = [m.mkCtor("Timed", null, iqEntry[])];
    m.fields[HostField.iq] = m.mkList(iqList[]);
    assert(modelDeliverStep(m));
    assert(m.ruleId == "deliver_in_4");
    assert(m.fields[HostField.iq].seqLen == 0);

    auto rDrop = flatDeliverDrop(s, martian);
    assert(rDrop.matched);
    assert(rDrop.ruleId == "deliver_in_4");
    assert(rDrop.dropSegment);

    // Case B: multicast source 224.0.0.1 -> dropped by deliver_in_4.
    FlatSegmentIn mcast;
    mcast.hasSrcIp = true;
    mcast.srcIp = 0xE000_0001u;
    mcast.hasDstIp = true;
    mcast.dstIp = 10;
    auto rMcast = flatDeliverDrop(s, mcast);
    assert(rMcast.matched && rMcast.ruleId == "deliver_in_4" && rMcast.dropSegment);

    // Case C: valid unicast source 9 -> NOT dropped by deliver_in_4.
    FlatSegmentIn validSeg;
    validSeg.hasSrcIp = true;
    validSeg.srcIp = 9;
    validSeg.hasDstIp = true;
    validSeg.dstIp = 10;
    auto rValid = flatDeliverDrop(s, validSeg);
    assert(!rValid.matched && !rValid.dropSegment);
}

@("flatOutputSegment matches modelOutputSegment byte-for-byte")
unittest
{
    static immutable ubyte[6] Q1 = ['a', 'b', 'c', 'd', 'e', 'f'];
    static immutable ubyte[4] Q2 = ['g', 'h', 'i', 'j'];

    ModelSockState ms;
    ms.localIp = [10, 0, 0, 1];
    ms.peerIp = [10, 0, 0, 2];
    ms.netmask = [255, 255, 255, 0];
    ms.localPort = 2000;
    ms.peerPort = 80;
    ms.iss = 1000;
    ms.sndUna = 1001;
    ms.sndNxt = 1003;
    ms.sndWnd = 4096;
    ms.rcvNxt = 500;
    ms.rcvBuf = 57_344;
    ms.rcvWnd = 57_344;
    ms.tMaxseg = 512;
    ms.nowMs = 42;
    ms.sndq = Q1[];
    ms.sndq2 = Q2[];

    ModelSegment mseg;
    assert(modelOutputSegment(ms, mseg));

    FlatSocketState fs = flatInitSocketState();
    fs.st = TcpState.ESTABLISHED;
    fs.hasLocalIp = true;
    fs.localIp = (10u << 24) | 1u;
    fs.hasLocalPort = true;
    fs.localPort = 2000;
    fs.hasPeerIp = true;
    fs.peerIp = (10u << 24) | 2u;
    fs.hasPeerPort = true;
    fs.peerPort = 80;
    fs.localIfIp = fs.localIp;
    fs.localNetmask = 0xFF00_0000u;
    fs.cb.iss = SeqLocal(1000);
    fs.cb.snd_una = SeqLocal(1001);
    fs.cb.snd_nxt = SeqLocal(1003);
    fs.cb.snd_max = SeqLocal(1003);
    fs.cb.snd_wnd = 4096;
    fs.cb.rcv_nxt = SeqForeign(500);
    fs.cb.rcv_adv = SeqForeign(500 + 57_344);
    fs.cb.rcv_wnd = 57_344;
    fs.cb.last_ack_sent = SeqForeign(500);
    fs.cb.t_maxseg = 512;
    fs.nowTicks = 42;
    fs.sndq = Q1[];
    fs.sndq2 = Q2[];

    FlatSocketState fsOrig = fs;
    FlatSegmentOut fseg;
    assert(flatOutputSegment(fs, false, fseg));
    assert(fseg.seq == mseg.seq);
    assert(fseg.ack == mseg.ack);
    assert(fseg.flags == mseg.flags);
    assert(fseg.win == mseg.win);
    assert(fseg.dataLen == mseg.dataLen);
    assert(fseg.data[0 .. fseg.dataLen] == mseg.data[0 .. mseg.dataLen]);

    // Also verify modelOutputSegment against reference arena Model.
    Model m;
    setupModelFromFlat(m, fsOrig);
    Value sockM = m.mapVal(m.fields[HostField.socks], 0);
    Value[5] oa = [
        m.mkAtom("FreeBSD_4_6_RELEASE"), Value.fls(), m.mkNum(fsOrig.nowTicks),
        m.fields[HostField.ifds], sockM
    ];
    Value r1 = m.atom("tcp_output_really", oa[]);
    assert(r1.kind != Value.Kind.unknown);
    Value outsegs = m.it.pool[r1.seqStart + 1];
    Value msg = m.it.pool[outsegs.seqStart];
    Value segV = m.it.pool[msg.seqStart];
    assert(m.recGet(segV, "seq").num == mseg.seq);
    assert(m.recGet(segV, "ack").num == mseg.ack);
    assert(m.recGet(segV, "win").num == mseg.win);
    assert(m.recGet(segV, "data").seqLen == mseg.dataLen);
}

@("model_output flat timer wrappers dispatch cleanly")
unittest
{
    bool expired = false;
    assert(!modelTick2Msl(300, 299, expired) && !expired);
    assert(modelTick2Msl(300, 300, expired) && expired);

    ModelSockState q;
    q.localIp = [10, 0, 2, 15];
    q.peerIp = [10, 0, 2, 2];
    q.netmask = [255, 255, 255, 0];
    q.localPort = 2000;
    q.peerPort = 80;
    q.iss = 1000;
    q.sndUna = 1001;
    q.sndNxt = 1001;
    q.sndWnd = 0;
    q.rcvNxt = 500;
    q.rcvBuf = 2048;
    q.rcvWnd = 2048;
    q.tMaxseg = 1460;
    q.nowMs = 6700;

    ModelTimerOutcome pOut;
    assert(modelTickPersist(q, 6700, true, pOut));
    assert(pOut.matched && pOut.hasSegment && pOut.seg.dataLen == 0);
    assert(pOut.seg.seq == 1001 && pOut.seg.ack == 500);

    ModelTimerOutcome kOut;
    assert(modelTickKeep(q, 6700, kOut));
    assert(kOut.matched && kOut.hasSegment);

    static immutable ubyte[2] PAY = ['h', 'i'];
    q.sndNxt = 1003;
    q.sndWnd = 4096;
    q.sndq = PAY[];
    q.nowMs = 22_600;
    RexmtTimer rt;
    rt.arm(RexmtMode.Rexmt, 0, 22_600);
    ModelTimerOutcome rOut;
    assert(modelTickRexmt(q, TcpState.ESTABLISHED, rt, rOut));
    assert(rOut.matched && rOut.hasSegment && !rOut.closeSocket);
    assert(rOut.seg.seq == 1001 && rOut.seg.dataLen == 2 && rOut.seg.data[0 .. 2] == PAY[]);
}

@("flat deliver_in_1/2/3 and RST rules match HOL4 semantics across states")
unittest
{
    enum uint LIP = (10u << 24) | 1u;
    enum uint PIP = (10u << 24) | 2u;

    // 1. deliver_in_1 passive open in LISTEN -> SYN_RECEIVED child + SYN,ACK.
    FlatSocketState lis = flatInitSocketState(TargetArch.bsd, 1);
    lis.st = TcpState.LISTEN;
    lis.hasLocalIp = true;
    lis.localIp = LIP;
    lis.hasLocalPort = true;
    lis.localPort = 8080;
    lis.localIfIp = LIP;
    lis.localNetmask = 0xFF00_0000u;
    lis.nextIss = 5000;
    lis.listenBacklog = 0;
    lis.listenBacklogMax = 4;
    lis.cb.t_advmss = OptNat.some(1460);

    FlatSegmentIn syn;
    syn.srcIp = PIP;
    syn.dstIp = LIP;
    syn.srcPort = 40000;
    syn.dstPort = 8080;
    syn.seq = 9000;
    syn.flags = TCP_SYN;
    syn.win = 16384;

    FlatSocketState child;
    FlatSegmentOut synAck;
    auto r1 = flatDeliverPassiveOpen(lis, syn, child, synAck);
    assert(r1.matched && r1.ruleId == "deliver_in_1" && r1.spawnedChild);
    assert(r1.nextState == TcpState.SYN_RECEIVED && r1.hasSegmentOut);
    assert(synAck.flags == (TCP_SYN | TCP_ACK) && synAck.seq == 5000 && synAck.ack == 9001);

    // 2. deliver_in_3 final ACK promotes child SYN_RECEIVED -> ESTABLISHED.
    FlatSegmentIn finAckHandshake;
    finAckHandshake.srcIp = PIP;
    finAckHandshake.dstIp = LIP;
    finAckHandshake.srcPort = 40000;
    finAckHandshake.dstPort = 8080;
    finAckHandshake.seq = 9001;
    finAckHandshake.ack = 5001;
    finAckHandshake.flags = TCP_ACK;
    finAckHandshake.win = 16384;

    FlatSegmentOut ackOut;
    auto r3 = flatDeliverSegment(child, finAckHandshake, ackOut);
    assert(r3.matched && r3.ruleId == "deliver_in_3" && !r3.hasSegmentOut);
    assert(child.st == TcpState.ESTABLISHED && child.cb.snd_una.raw == 5001);

    // 3. deliver_in_2 simultaneous open (bare SYN in SYN_SENT -> SYN_RECEIVED).
    FlatSocketState sim = flatInitSocketState(TargetArch.bsd, 1);
    sim.st = TcpState.SYN_SENT;
    sim.hasLocalIp = true;
    sim.localIp = LIP;
    sim.hasLocalPort = true;
    sim.localPort = 3000;
    sim.hasPeerIp = true;
    sim.peerIp = PIP;
    sim.hasPeerPort = true;
    sim.peerPort = 80;
    sim.localIfIp = LIP;
    sim.cb.iss = SeqLocal(2000);
    sim.cb.snd_una = SeqLocal(2000);
    sim.cb.snd_nxt = SeqLocal(2001);
    sim.cb.snd_max = SeqLocal(2001);

    FlatSegmentIn peerSyn;
    peerSyn.srcIp = PIP;
    peerSyn.dstIp = LIP;
    peerSyn.srcPort = 80;
    peerSyn.dstPort = 3000;
    peerSyn.seq = 7000;
    peerSyn.flags = TCP_SYN;
    peerSyn.win = 8192;

    FlatSegmentOut simOut;
    auto rSim = flatDeliverSegment(sim, peerSyn, simOut);
    assert(rSim.matched && rSim.ruleId == "deliver_in_2" && rSim.hasSegmentOut);
    assert(sim.st == TcpState.SYN_RECEIVED);
    assert(simOut.flags == (TCP_SYN | TCP_ACK) && simOut.seq == 2000 && simOut.ack == 7001);

    // 4. RFC 5961 RST placement: off-edge in-window draws challenge ACK, edge resets.
    FlatSegmentIn offRst;
    offRst.srcIp = PIP;
    offRst.dstIp = LIP;
    offRst.srcPort = 40000;
    offRst.dstPort = 8080;
    offRst.seq = 9010;
    offRst.flags = TCP_RST | TCP_ACK;
    FlatTransitionResult rstRes;
    FlatSegmentOut rstOut;
    assert(flatEvalRst(child, offRst, rstOut, rstRes) == FlatRstAction.challengeAck);
    assert(rstRes.hasSegmentOut && rstOut.flags == TCP_ACK && rstOut.ack == 9001);
    assert(child.st == TcpState.ESTABLISHED);

    FlatSegmentIn onRst = offRst;
    onRst.seq = 9001;
    rstRes = FlatTransitionResult.init;
    assert(flatEvalRst(child, onRst, rstOut, rstRes) == FlatRstAction.reset);
    assert(rstRes.closeSocket && child.st == TcpState.CLOSED);
}

private size_t buildTestTcpFrame(const(ubyte)[4] srcIp, const(ubyte)[4] dstIp,
        const(ubyte)[6] srcMac, const(ubyte)[6] dstMac, ushort sp, ushort dp,
        uint seq, uint ack, ubyte flags, ushort win, const(ubyte)[] payload, ubyte[] outBuf)
{
    ubyte[TCP_HLEN_MIN + 256] tcpSeg;
    TcpHeader th;
    th.srcPort(sp);
    th.dstPort(dp);
    th.seqNum(seq);
    th.ackNum(ack);
    th.setDataOffset(5);
    th.flags = flags;
    th.window(win);
    auto ts = MutPacketSlice(tcpSeg[0 .. TCP_HLEN_MIN]);
    assert(writeTcpHeader(ts, th));
    if (payload.length > 0)
        tcpSeg[TCP_HLEN_MIN .. TCP_HLEN_MIN + payload.length] = payload[];
    immutable size_t tcpLen = TCP_HLEN_MIN + payload.length;
    writeU16BE(tcpSeg[16 .. 18], tcpChecksum(srcIp, dstIp, tcpSeg[0 .. tcpLen]));

    EthHeader eh;
    eh.dstMac = dstMac;
    eh.srcMac = srcMac;
    eh.etherType = ETH_P_IP;
    auto es = MutPacketSlice(outBuf[0 .. ETH_HLEN]);
    assert(writeEthHeader(es, eh));

    Ipv4Header ih;
    ih.versionIhl = 0x45;
    ih.totalLength = cast(ushort)(IPV4_HLEN_MIN + tcpLen);
    ih.identification = 1;
    ih.setFlagsFragOffset(IPV4_FLAG_DF, 0);
    ih.ttl = 64;
    ih.protocol = IPPROTO_TCP;
    ih.srcAddr = srcIp;
    ih.dstAddr = dstIp;
    ih.checksum(0);
    auto is_ = MutPacketSlice(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    assert(writeIpv4Header(is_, ih));
    writeU16BE(outBuf[ETH_HLEN + 10 .. ETH_HLEN + 12],
            internetChecksum(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));
    outBuf[ETH_HLEN + IPV4_HLEN_MIN .. ETH_HLEN + IPV4_HLEN_MIN + tcpLen] = tcpSeg[0 .. tcpLen];
    return ETH_HLEN + IPV4_HLEN_MIN + tcpLen;
}

@("TIME_WAIT lost-ACK retransmitted-FIN regression (flat + wire)")
@trusted unittest
{
    // Part A: flat deliver_in_3 Case 4 in TIME_WAIT refreshes 2MSL and sends win=0 ACK.
    enum uint LIP = (10u << 24) | (0u << 16) | (2u << 8) | 15u;
    enum uint PIP = (10u << 24) | (0u << 16) | (2u << 8) | 2u;

    FlatSocketState tw = flatInitSocketState(TargetArch.bsd, 1);
    tw.relativeSlowTimer = true;
    tw.st = TcpState.TIME_WAIT;
    tw.hasLocalIp = true;
    tw.localIp = LIP;
    tw.hasLocalPort = true;
    tw.localPort = 8080;
    tw.hasPeerIp = true;
    tw.peerIp = PIP;
    tw.hasPeerPort = true;
    tw.peerPort = 31337;
    tw.localIfIp = LIP;
    tw.cb.snd_una = SeqLocal(2002);
    tw.cb.snd_nxt = SeqLocal(2002);
    tw.cb.snd_max = SeqLocal(2002);
    tw.cb.rcv_nxt = SeqForeign(700_002);
    tw.cb.tt_2msl.arm(220 + 60_000);
    tw.nowTicks = 20_220;

    FlatSegmentIn retransFin;
    retransFin.srcIp = PIP;
    retransFin.dstIp = LIP;
    retransFin.srcPort = 31337;
    retransFin.dstPort = 8080;
    retransFin.seq = 700_001;
    retransFin.ack = 2002;
    retransFin.flags = TCP_FIN | TCP_ACK;
    retransFin.win = 16384;

    FlatSegmentOut reAck;
    auto twRes = flatDeliverSegment(tw, retransFin, reAck);
    assert(twRes.matched && twRes.ruleId == "deliver_in_3" && twRes.hasSegmentOut);
    assert(twRes.timeWaitRefresh);
    assert(reAck.flags == TCP_ACK && reAck.win == 0 && reAck.seq == 2002 && reAck.ack == 700_002);
    assert(tw.cb.tt_2msl.deadline == 20_220 + 60); // 60 * tickScale=1 in flatSlowTimer

    // Part B: full Ipv4Stack + SocketTable wire path with dropped initial FIN-ACK.
    static immutable ubyte[4] hostIp = [10, 0, 2, 15];
    static immutable ubyte[4] mask = [255, 255, 255, 0];
    static immutable ubyte[4] peerIp = [10, 0, 2, 2];
    static immutable ubyte[6] hostMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    static immutable ubyte[6] peerMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];

    Ipv4Stack stack;
    UdpEndpoint udp;
    TcpEndpoint tcp;
    SocketTable tbl;
    Ipv4Config cfg;
    cfg.localIp = hostIp;
    cfg.netmask = mask;
    cfg.gateway = peerIp;
    cfg.localMac = hostMac;
    cfg.mtu = 1500;
    assert(stack.init(cfg));
    stack.arp.update(peerIp, peerMac, 1);
    assert(tbl.link(&stack, &udp, &tcp));

    ubyte[256] rxBuf, txBuf;
    int lfd = tbl.socket(SocketType.stream);
    assert(lfd >= 0);
    assert(tbl.bind(lfd, hostIp, 8080) == SocketError.ok);
    assert(tbl.listen(lfd, 4) == SocketError.ok);

    // Three-way handshake.
    size_t rlen = buildTestTcpFrame(peerIp, hostIp, peerMac, hostMac, 31337,
            8080, 700_000, 0, TCP_SYN, 16384, null, rxBuf[]);
    size_t tlen = tbl.ingest(rxBuf[0 .. rlen], 100, txBuf[]);
    assert(tlen > 0);
    int cfd;
    ubyte[4] accIp;
    ushort accPort;
    assert(tbl.accept(lfd, cfd, accIp, accPort) == SocketError.ok);

    PacketSlice ps = PacketSlice(txBuf[ETH_HLEN .. tlen]);
    Ipv4Header ihOut;
    assert(parseIpv4Header(ps, ihOut));
    TcpHeader thOut;
    assert(parseTcpHeader(ps, thOut));
    immutable uint hostIss = thOut.seqNum();

    rlen = buildTestTcpFrame(peerIp, hostIp, peerMac, hostMac, 31337, 8080,
            700_001, hostIss + 1, TCP_ACK, 16384, null, rxBuf[]);
    assert(tbl.ingest(rxBuf[0 .. rlen], 110, txBuf[]) == 0);

    // Active close -> FIN_WAIT_1 -> FIN_WAIT_2 -> TIME_WAIT (drop the emitted FIN-ACK!).
    assert(tbl.close(cfd, 200, txBuf[], tlen) == SocketError.ok && tlen > 0);
    rlen = buildTestTcpFrame(peerIp, hostIp, peerMac, hostMac, 31337, 8080,
            700_001, hostIss + 2, TCP_ACK, 16384, null, rxBuf[]);
    assert(tbl.ingest(rxBuf[0 .. rlen], 210, txBuf[]) == 0);

    size_t finFrameLen = buildTestTcpFrame(peerIp, hostIp, peerMac, hostMac,
            31337, 8080, 700_001, hostIss + 2, TCP_FIN | TCP_ACK, 16384, null, rxBuf[]);
    tlen = tbl.ingest(rxBuf[0 .. finFrameLen], 220, txBuf[]);
    assert(tlen > 0); // initial ACK emitted, then lost in transit!
    assert(!tbl.isOpen(cfd));

    // At t = 20_220, peer retransmits exact same FIN -> host re-ACKs (win 0) and refreshes 2MSL to 80_220.
    tlen = tbl.ingest(rxBuf[0 .. finFrameLen], 20_220, txBuf[]);
    assert(tlen > 0);
    ps = PacketSlice(txBuf[ETH_HLEN .. tlen]);
    assert(parseIpv4Header(ps, ihOut) && parseTcpHeader(ps, thOut));
    assert((thOut.flags & TCP_ACK) != 0 && thOut.window() == 0);
    assert(thOut.seqNum() == hostIss + 2 && thOut.ackNum() == 700_002);

    // At t = 70_000 (past initial 60_220, before refreshed 80_220), 2MSL must NOT expire yet.
    size_t dummyTx;
    assert(tbl.tickTimers(70_000, txBuf[], dummyTx) == 0);
    tlen = tbl.ingest(rxBuf[0 .. finFrameLen], 70_000, txBuf[]);
    assert(tlen > 0); // refreshed again to 130_000!

    // After t = 130_000, 2MSL expires cleanly and a follow-up FIN hits listener RST.
    assert(tbl.tickTimers(130_000, txBuf[], dummyTx) == 0);
    tlen = tbl.ingest(rxBuf[0 .. finFrameLen], 130_001, txBuf[]);
    assert(tlen > 0);
    ps = PacketSlice(txBuf[ETH_HLEN .. tlen]);
    assert(parseIpv4Header(ps, ihOut) && parseTcpHeader(ps, thOut));
    assert((thOut.flags & TCP_RST) != 0);
}

// Ticket 9a59b24d1e: pinned RTO boundaries and state guards.

@("RTO model boundaries and state guards match pinned rules")
unittest
{
    ModelSockState q;
    q.localIp = [10, 0, 2, 15];
    q.peerIp = [10, 0, 2, 2];
    q.netmask = [255, 255, 255, 0];
    q.localPort = 2000;
    q.peerPort = 80;
    q.iss = 1000;
    q.sndUna = 1001;
    q.sndNxt = 1003;
    q.sndWnd = 4096;
    q.rcvNxt = 500;
    q.rcvBuf = 2048;
    q.rcvWnd = 2048;
    q.tMaxseg = 1460;
    q.nowMs = 100;
    static immutable ubyte[2] PAY = ['h', 'i'];
    q.sndq = PAY[];

    RexmtTimer rt;
    ModelTimerOutcome rOut;

    // SYN_SENT drops at shift 11, not after a later manual clamp.
    rt.arm(RexmtMode.RexmtSyn, 10, 100);
    assert(modelTickRexmt(q, TcpState.SYN_SENT, rt, rOut));
    assert(rOut.matched && !rOut.closeSocket && rOut.hasSegment);
    rt.arm(RexmtMode.RexmtSyn, 11, 100);
    assert(modelTickRexmt(q, TcpState.SYN_SENT, rt, rOut));
    assert(rOut.matched && rOut.closeSocket && !rOut.hasSegment);

    // SYN_RECEIVED uses TCP_SYNACKMAXRXTSHIFT = 3 and emits RST|ACK.
    rt.arm(RexmtMode.Rexmt, 2, 100);
    assert(modelTickRexmt(q, TcpState.SYN_RECEIVED, rt, rOut));
    assert(rOut.matched && !rOut.closeSocket && rOut.hasSegment);
    rt.arm(RexmtMode.Rexmt, 3, 100);
    assert(modelTickRexmt(q, TcpState.SYN_RECEIVED, rt, rOut));
    assert(rOut.matched && rOut.closeSocket && rOut.hasSegment);
    assert(rOut.seg.flags == (TCP_RST | TCP_ACK));

    // Ordinary established RTO drops at shift 12.
    rt.arm(RexmtMode.Rexmt, 11, 100);
    assert(modelTickRexmt(q, TcpState.ESTABLISHED, rt, rOut));
    assert(rOut.matched && !rOut.closeSocket && rOut.hasSegment);
    rt.arm(RexmtMode.Rexmt, 12, 100);
    assert(modelTickRexmt(q, TcpState.ESTABLISHED, rt, rOut));
    assert(rOut.matched && rOut.closeSocket && rOut.hasSegment);
    assert(rOut.seg.flags == (TCP_RST | TCP_ACK));

    // The ordinary rule does not match these guarded states.
    foreach (st; [TcpState.CLOSE_WAIT, TcpState.FIN_WAIT_2, TcpState.TIME_WAIT])
    {
        rt.arm(RexmtMode.Rexmt, 0, 100);
        assert(!modelTickRexmt(q, st, rt, rOut));
        assert(!rOut.matched && !rOut.closeSocket && !rOut.hasSegment);
    }
}
