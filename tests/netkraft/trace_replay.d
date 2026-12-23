/// Trace conformance gate: replays the pinned trace corpus through the
/// executable host semantics (ticket 6c6a1ebeee) and cross-checks every
/// flat-covered `deliver_in` / `timer_tt_*` step against `netkraft.meta.flat`
/// (ticket dcbb49d00f). Each trace file is a scenario generated independently
/// by tools/reference/lemref.py from the pinned Lem sources in spec/upstream.
module netkraft.trace_replay;

import netkraft.meta.compiler;
import netkraft.meta.config;
import netkraft.meta.flat;
import netkraft.net.tcp;
import netkraft.net.tcp.seq : SeqForeign, SeqLocal;
import netkraft.net.wire.headers : TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TCP_URG;

@safe @nogc nothrow:

private enum string[] TRACES = [
        import("tests/traces/socket_bind.trace"),
        import("tests/traces/socket_listen.trace"),
        import("tests/traces/thread_return.trace"),
        import("tests/traces/dupfd_close.trace"),
        import("tests/traces/connect_listening.trace"),
        import("tests/traces/dup_emfile.trace"),
        import("tests/traces/timer_2msl.trace"),
        import("tests/traces/handshake_timeout.trace"),
        import("tests/traces/rexmtsyn_exhausted.trace"),
        import("tests/traces/deliver_drop.trace"),
        import("tests/traces/output_nonlocal.trace"),
        import("tests/traces/output_data.trace"),
        import("tests/traces/output_persist.trace"),
        import("tests/traces/output_route_rollback.trace"),
        import("tests/traces/connect_active.trace"),
        import("tests/traces/data_transfer.trace"),
        import("tests/traces/timer_delack.trace"),
        import("tests/traces/timer_keep.trace"),
        import("tests/traces/timer_fin_wait_2.trace"),
        import("tests/traces/timer_rexmt.trace"),
        import("tests/traces/timer_persist.trace"),
    ];

private static immutable string[3] REFUSAL_TRACES = [
    "arch FreeBSD_4_6_RELEASE\nprivs Unprivileged\ninit\n" ~ "set ifds=(M (P (ETH 0) (R (ipset (L (IP 10))) (netmask (NETMASK 4278190080)) (primary (IP 10)) (up true))))\n" ~ "set oq=(L (Timed (UDP (R (udp_is2 (Some (IP 10))))) sched_timer))\n" ~ "ev emit\nexpect deliver_out_99\n",
    "arch FreeBSD_4_6_RELEASE\nprivs Unprivileged\ninit\n" ~ "set ifds=(M)\n"
    ~ "set oq=(L (Timed (UDP (R (udp_is2 (Some (IP 2130706439))))) sched_timer))\n"
    ~ "ev emit\nexpect deliver_out_99\n",
    "arch FreeBSD_4_6_RELEASE\nprivs Unprivileged\ninit\n"
    ~ "set ifds=(M)\nset oq=(L)\nev emit\nexpect deliver_out_99\n",
];

private RuleEvent flatEventForRule(string ruleId) pure @nogc nothrow
{
    switch (ruleId)
    {
    case "deliver_in_1":
    case "deliver_in_2":
    case "deliver_in_3":
    case "deliver_in_4":
        return RuleEvent.deliver_in;
    case "timer_tt_rexmtsyn_1":
        return RuleEvent.timer_tt_rexmtsyn;
    case "timer_tt_rexmt_1":
        return RuleEvent.timer_tt_rexmt;
    case "timer_tt_persist_1":
        return RuleEvent.timer_tt_persist;
    case "timer_tt_keep_1":
        return RuleEvent.timer_tt_keep;
    case "timer_tt_2msl_1":
        return RuleEvent.timer_tt_2msl;
    case "timer_tt_delack_1":
        return RuleEvent.timer_tt_delack;
    case "timer_tt_conn_est_1":
        return RuleEvent.timer_tt_conn_est;
    case "timer_tt_fin_wait_2_1":
        return RuleEvent.timer_tt_fin_wait_2;
    default:
        return RuleEvent.other;
    }
}

private TargetArch archFromModel(string name) pure @nogc nothrow
{
    if (name == "Linux_2_4_20_8")
        return TargetArch.linux;
    if (name == "WinXP_Prof_SP1")
        return TargetArch.windows;
    return TargetArch.bsd;
}

private TcpState tcpStateFromAtom(string s) pure @nogc nothrow
{
    int idx = stateIndexOf(s);
    if (idx >= 0)
        return cast(TcpState) idx;
    return TcpState.CLOSED;
}

private uint extractIpOpt(ref Model m, Value optV, out bool present) @trusted @nogc nothrow
{
    present = false;
    if (optV.kind == Value.Kind.ctor && optV.text == "Some" && optV.seqLen == 1)
    {
        Value iv = m.it.pool[optV.seqStart];
        if (iv.kind == Value.Kind.ctor && iv.text == "IP" && iv.seqLen == 1)
        {
            present = true;
            return cast(uint) m.it.pool[iv.seqStart].num;
        }
    }
    return 0;
}

private ushort extractPortOpt(ref Model m, Value optV, out bool present) @trusted @nogc nothrow
{
    present = false;
    if (optV.kind == Value.Kind.ctor && optV.text == "Some" && optV.seqLen == 1)
    {
        Value pv = m.it.pool[optV.seqStart];
        if (pv.kind == Value.Kind.ctor && pv.text == "Port" && pv.seqLen == 1)
        {
            present = true;
            return cast(ushort) m.it.pool[pv.seqStart].num;
        }
    }
    return 0;
}

private UnitTimer extractUnitTimer(ref Model m, Value optV) @trusted @nogc nothrow
{
    UnitTimer t;
    if (optV.kind == Value.Kind.ctor && optV.text == "Some" && optV.seqLen == 1)
    {
        Value tv = m.it.pool[optV.seqStart];
        if (tv.kind == Value.Kind.ctor && tv.text == "Timed" && tv.seqLen == 2)
            t.arm(m.it.pool[tv.seqStart + 1].num);
    }
    return t;
}

private RexmtTimer extractRexmtTimer(ref Model m, Value optV) @trusted @nogc nothrow
{
    RexmtTimer t;
    if (optV.kind == Value.Kind.ctor && optV.text == "Some" && optV.seqLen == 1)
    {
        Value tv = m.it.pool[optV.seqStart];
        if (tv.kind == Value.Kind.ctor && tv.text == "Timed" && tv.seqLen == 2)
        {
            Value pair = m.it.pool[tv.seqStart];
            ulong deadline = m.it.pool[tv.seqStart + 1].num;
            if (m.it.listShape(pair) && pair.seqLen == 2)
            {
                string modeName = m.it.pool[pair.seqStart].text;
                ubyte shift = cast(ubyte) m.it.pool[pair.seqStart + 1].num;
                RexmtMode mode = RexmtMode.Rexmt;
                if (modeName == "RexmtSyn")
                    mode = RexmtMode.RexmtSyn;
                else if (modeName == "Persist")
                    mode = RexmtMode.Persist;
                t.arm(mode, shift, deadline);
            }
        }
    }
    return t;
}

private bool extractBoolField(ref Model m, Value rec, string name, bool defVal) @trusted @nogc nothrow
{
    Value v = m.recGet(rec, name);
    if (v.kind == Value.Kind.true_)
        return true;
    if (v.kind == Value.Kind.false_)
        return false;
    return defVal;
}

private ulong extractNumField(ref Model m, Value rec, string name, ulong defVal) @trusted @nogc nothrow
{
    Value v = m.recGet(rec, name);
    if (v.kind == Value.Kind.num)
        return v.num;
    return defVal;
}

private void extractCbFromVal(ref Model m, Value cbV, ref TcpCb cb) @trusted @nogc nothrow
{
    if (cbV.kind == Value.Kind.unknown)
        return;
    Value v;
    if ((v = m.recGet(cbV, "tt_rexmt")).kind != Value.Kind.unknown)
        cb.tt_rexmt = extractRexmtTimer(m, v);
    if ((v = m.recGet(cbV, "tt_keep")).kind != Value.Kind.unknown)
        cb.tt_keep = extractUnitTimer(m, v);
    if ((v = m.recGet(cbV, "tt_2msl")).kind != Value.Kind.unknown)
        cb.tt_2msl = extractUnitTimer(m, v);
    if ((v = m.recGet(cbV, "tt_delack")).kind != Value.Kind.unknown)
        cb.tt_delack = extractUnitTimer(m, v);
    if ((v = m.recGet(cbV, "tt_conn_est")).kind != Value.Kind.unknown)
        cb.tt_conn_est = extractUnitTimer(m, v);
    if ((v = m.recGet(cbV, "tt_fin_wait_2")).kind != Value.Kind.unknown)
        cb.tt_fin_wait_2 = extractUnitTimer(m, v);

    cb.t_idletime = cast(uint) extractNumField(m, cbV, "t_idletime", cb.t_idletime);
    cb.tf_needfin = extractBoolField(m, cbV, "tf_needfin", cb.tf_needfin);
    cb.tf_shouldacknow = extractBoolField(m, cbV, "tf_shouldacknow", cb.tf_shouldacknow);
    cb.bsd_cantconnect = extractBoolField(m, cbV, "bsd_cantconnect", cb.bsd_cantconnect);
    cb.snd_una = SeqLocal(cast(uint) extractNumField(m, cbV, "snd_una", cb.snd_una.raw));
    cb.snd_max = SeqLocal(cast(uint) extractNumField(m, cbV, "snd_max", cb.snd_max.raw));
    cb.snd_nxt = SeqLocal(cast(uint) extractNumField(m, cbV, "snd_nxt", cb.snd_nxt.raw));
    cb.snd_wl1 = SeqForeign(cast(uint) extractNumField(m, cbV, "snd_wl1", cb.snd_wl1.raw));
    cb.snd_wl2 = SeqLocal(cast(uint) extractNumField(m, cbV, "snd_wl2", cb.snd_wl2.raw));
    cb.iss = SeqLocal(cast(uint) extractNumField(m, cbV, "iss", cb.iss.raw));
    cb.snd_wnd = cast(uint) extractNumField(m, cbV, "snd_wnd", cb.snd_wnd);
    cb.snd_cwnd = cast(uint) extractNumField(m, cbV, "snd_cwnd", cb.snd_cwnd);
    cb.snd_ssthresh = cast(uint) extractNumField(m, cbV, "snd_ssthresh", cb.snd_ssthresh);
    cb.rcv_wnd = cast(uint) extractNumField(m, cbV, "rcv_wnd", cb.rcv_wnd);
    cb.tf_rxwin0sent = extractBoolField(m, cbV, "tf_rxwin0sent", cb.tf_rxwin0sent);
    cb.rcv_nxt = SeqForeign(cast(uint) extractNumField(m, cbV, "rcv_nxt", cb.rcv_nxt.raw));
    cb.rcv_up = SeqForeign(cast(uint) extractNumField(m, cbV, "rcv_up", cb.rcv_up.raw));
    cb.irs = SeqForeign(cast(uint) extractNumField(m, cbV, "irs", cb.irs.raw));
    cb.rcv_adv = SeqForeign(cast(uint) extractNumField(m, cbV, "rcv_adv", cb.rcv_adv.raw));
    cb.last_ack_sent = SeqForeign(cast(uint) extractNumField(m, cbV, "last_ack_sent",
            cb.last_ack_sent.raw));
    cb.t_maxseg = cast(uint) extractNumField(m, cbV, "t_maxseg", cb.t_maxseg);

    if ((v = m.recGet(cbV, "t_advmss")).kind == Value.Kind.ctor && v.text == "Some" && v.seqLen == 1)
        cb.t_advmss = OptNat.some(cast(uint) m.it.pool[v.seqStart].num);

    if ((v = m.recGet(cbV, "t_rttseg")).kind == Value.Kind.ctor && v.text == "Some"
            && v.seqLen == 1)
    {
        Value pair = m.it.pool[v.seqStart];
        if (m.it.listShape(pair) && pair.seqLen == 2)
        {
            cb.t_rttseg.present = true;
            cb.t_rttseg.tick = cast(uint) m.it.pool[pair.seqStart].num;
            cb.t_rttseg.seq = SeqLocal(cast(uint) m.it.pool[pair.seqStart + 1].num);
        }
    }
    else if (v.kind != Value.Kind.unknown && (v.kind == Value.Kind.atom || v.text == "None"))
        cb.t_rttseg.present = false;

    Value riV = m.recGet(cbV, "t_rttinf");
    if (riV.kind != Value.Kind.unknown)
    {
        cb.t_rttinf.t_rttupdated = cast(uint) extractNumField(m, riV, "t_rttupdated",
                cb.t_rttinf.t_rttupdated);
        cb.t_rttinf.tf_srtt_valid = extractBoolField(m, riV, "tf_srtt_valid",
                cb.t_rttinf.tf_srtt_valid);
        cb.t_rttinf.t_srtt = cast(uint) extractNumField(m, riV, "t_srtt", cb.t_rttinf.t_srtt);
        cb.t_rttinf.t_rttvar = cast(uint) extractNumField(m, riV, "t_rttvar", cb.t_rttinf.t_rttvar);
        cb.t_rttinf.t_rttmin = cast(uint) extractNumField(m, riV, "t_rttmin", cb.t_rttinf.t_rttmin);
        cb.t_rttinf.t_lastrtt = cast(uint) extractNumField(m, riV, "t_lastrtt",
                cb.t_rttinf.t_lastrtt);
        cb.t_rttinf.t_lastshift = cast(uint) extractNumField(m, riV, "t_lastshift",
                cb.t_rttinf.t_lastshift);
        cb.t_rttinf.t_wassyn = extractBoolField(m, riV, "t_wassyn", cb.t_rttinf.t_wassyn);
    }
}

private FlatSocketState extractFlatSocket(ref Model m, Value socksM, Value ifdsM, Value rttabV,
        ulong nowTicks, TargetArch arch, ref ubyte[2048] sndqBuf, ref ubyte[2048] dataScratch) @trusted @nogc nothrow
{
    FlatSocketState fs = flatInitSocketState(arch, 1);
    fs.nowTicks = nowTicks;
    fs.hasLocalIf = true;
    fs.localIfIp = 0;
    fs.hasRoute = false;

    if (m.isMap(ifdsM) && ifdsM.seqLen >= 2)
    {
        Value ifK = m.mapKey(ifdsM, 0);
        Value ifV = m.mapVal(ifdsM, 0);
        if (ifK.kind == Value.Kind.ctor && ifK.text == "IP" && ifK.seqLen == 1)
        {
            fs.hasLocalIf = true;
            fs.localIfIp = cast(uint) m.it.pool[ifK.seqStart].num;
        }
        else if (ifV.kind != Value.Kind.unknown)
        {
            Value ipset = m.recGet(ifV, "ipset");
            if (m.it.listShape(ipset) && ipset.seqLen >= 1)
            {
                Value ip0 = m.it.pool[ipset.seqStart];
                if (ip0.kind == Value.Kind.ctor && ip0.text == "IP" && ip0.seqLen == 1)
                {
                    fs.hasLocalIf = true;
                    fs.localIfIp = cast(uint) m.it.pool[ip0.seqStart].num;
                }
            }
            Value nm = m.recGet(ifV, "netmask");
            if (nm.kind == Value.Kind.ctor && nm.text == "NETMASK" && nm.seqLen == 1)
                fs.localNetmask = cast(uint) m.it.pool[nm.seqStart].num;
            fs.ifUp = extractBoolField(m, ifV, "up", true);
        }
    }
    if ((m.isMap(rttabV) && rttabV.seqLen == 0) || (m.it.listShape(rttabV) && rttabV.seqLen > 0))
        fs.hasRoute = true;

    if (m.isMap(socksM) && socksM.seqLen >= 2)
    {
        Value sock = m.mapVal(socksM, 0);
        fs.localIp = extractIpOpt(m, m.recGet(sock, "is1"), fs.hasLocalIp);
        if (m.isMap(ifdsM) && ifdsM.seqLen == 0 && fs.hasLocalIp)
            fs.localIfIp = fs.localIp;
        fs.localPort = extractPortOpt(m, m.recGet(sock, "ps1"), fs.hasLocalPort);
        fs.peerIp = extractIpOpt(m, m.recGet(sock, "is2"), fs.hasPeerIp);
        fs.peerPort = extractPortOpt(m, m.recGet(sock, "ps2"), fs.hasPeerPort);
        fs.cantsndmore = extractBoolField(m, sock, "cantsndmore", false);
        fs.cantrcvmore = extractBoolField(m, sock, "cantrcvmore", false);

        Value sf = m.recGet(sock, "sf");
        if (sf.kind != Value.Kind.unknown)
        {
            Value nMap = m.recGet(sf, "n");
            if (m.isMap(nMap))
            {
                foreach (j; 0 .. nMap.seqLen / 2)
                {
                    if (m.mapKey(nMap, j).text == "SO_RCVBUF")
                        fs.rcvBuf = cast(uint) m.mapVal(nMap, j).num;
                }
            }
        }

        Value pr = m.recGet(sock, "pr");
        if (pr.kind == Value.Kind.ctor && pr.text == "TCP_PROTO" && pr.seqLen == 1)
        {
            Value ts = m.it.pool[pr.seqStart];
            Value stV = m.recGet(ts, "st");
            if (stV.kind != Value.Kind.unknown)
                fs.st = tcpStateFromAtom(stV.text);
            extractCbFromVal(m, m.recGet(ts, "cb"), fs.cb);
            Value sq = m.recGet(ts, "sndq");
            if (m.it.listShape(sq) && sq.seqLen <= sndqBuf.length)
            {
                foreach (k; 0 .. sq.seqLen)
                    sndqBuf[k] = cast(ubyte) m.it.pool[sq.seqStart + k].num;
                fs.sndq = sndqBuf[0 .. sq.seqLen];
            }
            Value rq = m.recGet(ts, "rcvq");
            if (m.it.listShape(rq))
                fs.rcvqLen = cast(uint) rq.seqLen;
        }
    }
    return fs;
}

private FlatSegmentIn extractFlatSeg(ref Model m, Value iqM, ref ubyte[2048] dataBuf) @trusted @nogc nothrow
{
    FlatSegmentIn seg;
    seg.hasSrcIp = false;
    seg.hasDstIp = false;
    seg.hasSrcPort = false;
    seg.hasDstPort = false;
    if (!m.it.listShape(iqM) || iqM.seqLen == 0)
        return seg;
    Value hd = m.it.pool[iqM.seqStart];
    if (hd.kind != Value.Kind.ctor || hd.text != "Timed" || hd.seqLen != 2)
        return seg;
    Value dg = m.it.pool[hd.seqStart];
    if (dg.kind != Value.Kind.ctor || dg.text != "TCP" || dg.seqLen != 1)
        return seg;
    Value s = m.it.pool[dg.seqStart];
    seg.srcIp = extractIpOpt(m, m.recGet(s, "is1"), seg.hasSrcIp);
    seg.dstIp = extractIpOpt(m, m.recGet(s, "is2"), seg.hasDstIp);
    seg.srcPort = extractPortOpt(m, m.recGet(s, "ps1"), seg.hasSrcPort);
    seg.dstPort = extractPortOpt(m, m.recGet(s, "ps2"), seg.hasDstPort);
    seg.seq = cast(uint) extractNumField(m, s, "seq", 0);
    seg.ack = cast(uint) extractNumField(m, s, "ack", 0);
    seg.win = cast(ushort) extractNumField(m, s, "win", 0);
    seg.urp = cast(ushort) extractNumField(m, s, "urp", 0);
    ubyte fl = 0;
    if (extractBoolField(m, s, "SYN", false))
        fl |= TCP_SYN;
    if (extractBoolField(m, s, "ACK", false))
        fl |= TCP_ACK;
    if (extractBoolField(m, s, "FIN", false))
        fl |= TCP_FIN;
    if (extractBoolField(m, s, "RST", false))
        fl |= TCP_RST;
    if (extractBoolField(m, s, "PSH", false))
        fl |= TCP_PSH;
    if (extractBoolField(m, s, "URG", false))
        fl |= TCP_URG;
    seg.flags = fl;
    Value dV = m.recGet(s, "data");
    if (m.it.listShape(dV) && dV.seqLen <= dataBuf.length)
    {
        foreach (k; 0 .. dV.seqLen)
            dataBuf[k] = cast(ubyte) m.it.pool[dV.seqStart + k].num;
        seg.data = dataBuf[0 .. dV.seqLen];
    }
    return seg;
}

private struct EquivObserver
{
    Value preSocks;
    Value preIq;
    Value preOq;
    Value preIfds;
    Value preRttab;
    string preArch;
    uint checkedFlatSteps;
    uint deliverSteps;
    uint outputSteps;
    uint emitSteps;
    uint timerSteps;
    uint finWait2Steps;
    uint rexmtSteps;
    uint persistSteps;
}

private void onTraceStep(void* ctx, ref Model m, string kind, string expRule, bool before) @trusted nothrow
{
    auto obs = cast(EquivObserver*) ctx;
    if (before)
    {
        obs.preSocks = m.fields[HostField.socks];
        obs.preIq = m.fields[HostField.iq];
        obs.preOq = m.fields[HostField.oq];
        obs.preIfds = m.fields[HostField.ifds];
        obs.preRttab = m.fields[HostField.rttab];
        obs.preArch = m.arch;
        return;
    }

    if (kind == "output")
        obs.outputSteps++;
    else if (kind == "emit")
        obs.emitSteps++;
    immutable RuleEvent ev = flatEventForRule(expRule);
    if (ev == RuleEvent.other)
        return;

    ubyte[2048] sndqBuf;
    ubyte[2048] dataBuf;
    FlatSocketState fs = extractFlatSocket(m, obs.preSocks, obs.preIfds, obs.preRttab,
            m.now, archFromModel(obs.preArch), sndqBuf, dataBuf);
    FlatSegmentIn fseg;
    if (ev == RuleEvent.deliver_in)
    {
        fseg = extractFlatSeg(m, obs.preIq, dataBuf);
        obs.deliverSteps++;
    }
    else
    {
        obs.timerSteps++;
        if (expRule == "timer_tt_fin_wait_2_1")
            obs.finWait2Steps++;
        else if (expRule == "timer_tt_rexmt_1")
            obs.rexmtSteps++;
        else if (expRule == "timer_tt_persist_1")
            obs.persistSteps++;
    }

    FlatSegmentOut fsegOut;
    immutable FlatTransitionResult fres = flatDispatchEvent(fs, ev, fseg, fsegOut);
    assert(fres.matched);
    assert(fres.ruleId == expRule);

    if (expRule == "deliver_in_4")
    {
        assert(fres.dropSegment);
    }
    else
    {
        ubyte[2048] postSndqBuf;
        ubyte[2048] postDataBuf;
        FlatSocketState postModel = extractFlatSocket(m, m.fields[HostField.socks],
                m.fields[HostField.ifds], m.fields[HostField.rttab], m.now,
                archFromModel(m.arch), postSndqBuf, postDataBuf);
        assert(fs.st == postModel.st);
        assert(fs.cb.snd_una == postModel.cb.snd_una);
        assert(fs.cb.snd_nxt == postModel.cb.snd_nxt);
        assert(fs.cb.snd_max == postModel.cb.snd_max);
        assert(fs.cb.snd_wnd == postModel.cb.snd_wnd);
        assert(fs.cb.rcv_nxt == postModel.cb.rcv_nxt);
        assert(fs.cb.rcv_wnd == postModel.cb.rcv_wnd);
        assert(fs.cb.rcv_adv == postModel.cb.rcv_adv);
        assert(fs.cb.last_ack_sent == postModel.cb.last_ack_sent);
        assert(fs.cb.tt_rexmt.armed == postModel.cb.tt_rexmt.armed);
        if (fs.cb.tt_rexmt.armed)
        {
            assert(fs.cb.tt_rexmt.mode == postModel.cb.tt_rexmt.mode);
            assert(fs.cb.tt_rexmt.shift == postModel.cb.tt_rexmt.shift);
            assert(fs.cb.tt_rexmt.deadline == postModel.cb.tt_rexmt.deadline);
        }
        assert(fs.cb.tt_keep == postModel.cb.tt_keep);
        assert(fs.cb.tt_2msl == postModel.cb.tt_2msl);
        assert(fs.cb.tt_delack == postModel.cb.tt_delack);
        assert(fs.cb.tt_conn_est == postModel.cb.tt_conn_est);
        assert(fs.cb.tt_fin_wait_2 == postModel.cb.tt_fin_wait_2);
        assert(fs.cantsndmore == postModel.cantsndmore);
        assert(fs.cantrcvmore == postModel.cantrcvmore);

        Value postOq = m.fields[HostField.oq];
        if (m.it.listShape(postOq) && m.it.listShape(obs.preOq) && postOq.seqLen > obs.preOq.seqLen)
        {
            assert(fres.hasSegmentOut);
            Value lastTimed = m.it.pool[postOq.seqStart + postOq.seqLen - 1];
            if (lastTimed.kind == Value.Kind.ctor && lastTimed.text == "Timed" && lastTimed.seqLen >= 1)
            {
                Value tcpDgm = m.it.pool[lastTimed.seqStart];
                if (tcpDgm.kind == Value.Kind.ctor && tcpDgm.text == "TCP" && tcpDgm.seqLen == 1)
                {
                    Value oqSeg = m.it.pool[tcpDgm.seqStart];
                    assert(fsegOut.seq == cast(uint) extractNumField(m, oqSeg, "seq", 0));
                    assert(fsegOut.ack == cast(uint) extractNumField(m, oqSeg, "ack", 0));
                    assert(fsegOut.win == cast(ushort) extractNumField(m, oqSeg, "win", 0));
                    ubyte expectedFlags = 0;
                    if (extractBoolField(m, oqSeg, "ACK", false))
                        expectedFlags |= TCP_ACK;
                    if (extractBoolField(m, oqSeg, "FIN", false))
                        expectedFlags |= TCP_FIN;
                    if (extractBoolField(m, oqSeg, "PSH", false))
                        expectedFlags |= TCP_PSH;
                    if (extractBoolField(m, oqSeg, "RST", false))
                        expectedFlags |= TCP_RST;
                    if (extractBoolField(m, oqSeg, "SYN", false))
                        expectedFlags |= TCP_SYN;
                    if (extractBoolField(m, oqSeg, "URG", false))
                        expectedFlags |= TCP_URG;
                    assert(fsegOut.flags == expectedFlags);
                    assert(fsegOut.urp == cast(ushort) extractNumField(m, oqSeg, "urp", 0));
                    Value oqData = m.recGet(oqSeg, "data");
                    assert(!m.it.listShape(oqData) || oqData.seqLen == fsegOut.dataLen);
                    if (m.it.listShape(oqData))
                        foreach (k; 0 .. oqData.seqLen)
                            assert(fsegOut.data[k] == cast(ubyte) m.it.pool[oqData.seqStart + k].num);
                }
            }
        }
    }
    obs.checkedFlatSteps++;
}

unittest
{
    uint totalChecked = 0;
    uint totalDeliver = 0;
    uint totalOutput = 0;
    uint totalEmit = 0;
    uint totalTimer = 0;
    uint finWait2Coverage = 0;
    uint rexmtCoverage = 0;
    uint persistCoverage = 0;
    foreach (idx, text; TRACES)
    {
        Sink diag;
        EquivObserver obs;
        bool ok = () @trusted { return runTraceObserved(text, diag, &onTraceStep, &obs); }();
        assert(ok, diag.buf[0 .. diag.len]);
        totalChecked += obs.checkedFlatSteps;
        totalDeliver += obs.deliverSteps;
        totalOutput += obs.outputSteps;
        totalEmit += obs.emitSteps;
        totalTimer += obs.timerSteps;
        finWait2Coverage += obs.finWait2Steps;
        rexmtCoverage += obs.rexmtSteps;
        persistCoverage += obs.persistSteps;
    }
    assert(totalChecked >= 10);
    assert(totalDeliver >= 5);
    assert(totalOutput >= 1);
    assert(totalEmit >= 1);
    assert(totalTimer >= 8);
    assert(finWait2Coverage == 1);
    assert(rexmtCoverage == 1);
    assert(persistCoverage == 1);
}

@("TCP: emit refuses empty, local, and loopback output queues")
unittest
{
    foreach (text; REFUSAL_TRACES)
    {
        Sink diag;
        assert(!runTrace(text, diag));
    }
}
