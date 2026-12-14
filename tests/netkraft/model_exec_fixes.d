/// Regression tests for the model-executor fixes in netkraft.net.tcp
/// (ticket c863b73995). Each unittest drives the executor through its
/// public atom-dispatch entry point, the smallest harness that reaches
/// the fixed code paths directly.
///
/// Covered: seq32_diff mod-2^32 difference; the TAKE prefix clamp; the
/// auto_outroute masked address comparison; modular Seq32 ordering in
/// calculate_bsd_rcv_wnd and tcp_output_really across the 2^32 wrap;
/// and the capacity checks on the fixed-size helper arrays.
module netkraft.model_exec_fixes;

import netkraft.meta.compiler;
import netkraft.net.tcp;

@safe @nogc nothrow:

// ---------------------------------------------------------------------------
// Value builders (trace spelling: IP / NETMASK / ETH wrappers)
// ---------------------------------------------------------------------------

private Value mkIp(ref Model m, ulong x) @nogc nothrow
{
    Value[1] a = [m.mkNum(x)];
    return m.mkCtor("IP", null, a[]);
}

private Value mkNetmask(ref Model m, ulong x) @nogc nothrow
{
    Value[1] a = [m.mkNum(x)];
    return m.mkCtor("NETMASK", null, a[]);
}

private Value mkEth(ref Model m, ulong x) @nogc nothrow
{
    Value[1] a = [m.mkNum(x)];
    return m.mkCtor("ETH", null, a[]);
}

/// The inner num of an IP-shaped value.
private ulong ipOf(ref Model m, Value v) @nogc nothrow
{
    assert(v.kind == Value.Kind.ctor && v.text == "IP" && v.seqLen == 1);
    return m.it.pool[v.seqStart].num;
}

// ---------------------------------------------------------------------------
// seq32_diff: mod-2^32 difference in the signed 32-bit range
// ---------------------------------------------------------------------------

@("seq32_diff wraps mod 2^32, not mod 2^64")
unittest
{
    Model m;
    m.setup("FreeBSD_4_6_RELEASE");

    // Plain order.
    Value[2] fwd = [m.mkNum(100), m.mkNum(40)];
    Value r = m.atom("seq32_diff", fwd[]);
    assert(r.kind == Value.Kind.num && r.num == 60);

    // Across the wrap: 0x18 lies 40 octets ahead of 0xFFFF_FFF0.
    Value[2] wrap = [m.mkNum(0x18), m.mkNum(0xFFFF_FFF0u)];
    r = m.atom("seq32_diff", wrap[]);
    assert(r.kind == Value.Kind.num && r.num == 40);

    // A negative difference has no nat value in the model: unknown.
    // The old code returned the mod-2^64 wrap (2^64 - 60) as a num.
    Value[2] back = [m.mkNum(40), m.mkNum(100)];
    assert(m.atom("seq32_diff", back[]).kind == Value.Kind.unknown);
    Value[2] backWrap = [m.mkNum(0xFFFF_FFF0u), m.mkNum(0x18)];
    assert(m.atom("seq32_diff", backWrap[]).kind == Value.Kind.unknown);

    // Exact half-space distance is ambiguous: unknown as well.
    Value[2] half = [m.mkNum(0x8000_0000u), m.mkNum(0)];
    assert(m.atom("seq32_diff", half[]).kind == Value.Kind.unknown);

    // Equality.
    Value[2] eq = [m.mkNum(7), m.mkNum(7)];
    r = m.atom("seq32_diff", eq[]);
    assert(r.kind == Value.Kind.num && r.num == 0);
}

// ---------------------------------------------------------------------------
// TAKE: prefix of m elements, clamped to the available length
// ---------------------------------------------------------------------------

@("TAKE returns min m len elements")
unittest
{
    Model m;
    m.setup("FreeBSD_4_6_RELEASE");
    Value[5] xs = [
        m.mkNum(11), m.mkNum(22), m.mkNum(33), m.mkNum(44), m.mkNum(55)
    ];
    Value l = m.mkList(xs[]);

    // m smaller than the list: the old code returned all five.
    Value[2] t3 = [m.mkNum(3), l];
    Value r = m.atom("TAKE", t3[]);
    assert(m.isList(r) && r.seqLen == 3);
    assert(m.listAt(r, 0).num == 11 && m.listAt(r, 1).num == 22 && m.listAt(r, 2).num == 33);

    // m equal to the length: the whole list.
    Value[2] t5 = [m.mkNum(5), l];
    r = m.atom("TAKE", t5[]);
    assert(m.isList(r) && r.seqLen == 5);

    // m larger than the length: clamp to the whole list.
    Value[2] t9 = [m.mkNum(9), l];
    r = m.atom("TAKE", t9[]);
    assert(m.isList(r) && r.seqLen == 5);

    // m beyond the uint range still clamps (the total HOL TAKE).
    Value[2] tBig = [m.mkNum(0x1_0000_0000UL), l];
    r = m.atom("TAKE", tBig[]);
    assert(m.isList(r) && r.seqLen == 5);

    // m zero: empty prefix.
    Value[2] t0 = [m.mkNum(0), l];
    r = m.atom("TAKE", t0[]);
    assert(m.isList(r) && r.seqLen == 0);
}

// ---------------------------------------------------------------------------
// auto_outroute: masked address equality against the routing table
// ---------------------------------------------------------------------------

@("auto_outroute matches routes by masked address equality")
unittest
{
    Model m;
    m.setup("FreeBSD_4_6_RELEASE");

    // Route A: 10.1.0.0/24 via ETH 0 (interface down).
    // Route B: 10.2.0.0/24 via ETH 1 (interface up, primary 10.2.0.5).
    int[3] rtIds = [
        strId("destination_ip"), strId("destination_netmask"), strId("ifid")
    ];
    Value[3] rtA = [
        mkIp(m, 0x0A01_0000u), mkNetmask(m, 0xFFFF_FF00u), mkEth(m, 0)
    ];
    Value[3] rtB = [
        mkIp(m, 0x0A02_0000u), mkNetmask(m, 0xFFFF_FF00u), mkEth(m, 1)
    ];
    Value[2] rts = [m.mkCtor("", rtIds[], rtA[]), m.mkCtor("", rtIds[], rtB[])];
    Value rttab = m.mkList(rts[]);

    int[2] ifIds = [strId("up"), strId("primary")];
    Value[2] dA = [Value.fls(), mkIp(m, 0x0A01_0005u)];
    Value[2] dB = [Value.tru(), mkIp(m, 0x0A02_0005u)];
    Value[4] ifSlots = [
        mkEth(m, 0), m.mkCtor("", ifIds[], dA[]), mkEth(m, 1),
        m.mkCtor("", ifIds[], dB[])
    ];
    Value ifds = m.mkCtor("FMap", null, ifSlots[]);

    // Destination in route B's prefix: the first matching up interface wins.
    // The old bool-vs-num comparison returned no route or unknown here.
    Value[4] oa1 = [mkIp(m, 0x0A02_0009u), m.none(), rttab, ifds];
    Value r = m.atom("auto_outroute", oa1[]);
    assert(m.isList(r) && r.seqLen == 1);
    assert(ipOf(m, m.listAt(r, 0)) == 0x0A02_0005u);

    // Destination in route A's prefix: A matches but its interface is down,
    // so the FILTER drops it and the result is the empty set.
    Value[4] oa2 = [mkIp(m, 0x0A01_0009u), m.none(), rttab, ifds];
    r = m.atom("auto_outroute", oa2[]);
    assert(m.isList(r) && r.seqLen == 0);

    // Destination outside every prefix: no route.
    Value[4] oa3 = [mkIp(m, 0x0A09_0909u), m.none(), rttab, ifds];
    r = m.atom("auto_outroute", oa3[]);
    assert(m.isList(r) && r.seqLen == 0);

    // A caller-chosen source address is still used unchecked.
    Value[4] oa4 = [
        mkIp(m, 0x0A09_0909u), m.some(mkIp(m, 0x7F00_0001u)), rttab, ifds
    ];
    r = m.atom("auto_outroute", oa4[]);
    assert(m.isList(r) && r.seqLen == 1);
    assert(ipOf(m, m.listAt(r, 0)) == 0x7F00_0001u);
}

// ---------------------------------------------------------------------------
// calculate_bsd_rcv_wnd: modular ordering of rcv_adv against rcv_nxt
// ---------------------------------------------------------------------------

/// Sockflags record form with an explicit SO_RCVBUF. The SF_DEFAULT
/// abbreviation table (57344 octets) would need a bigger octet queue
/// than the model pool (24576 slots) holds for this test.
private Value rcvSf(ref Model m, ulong rcvBuf) @nogc nothrow
{
    Value[2] nSlots = [m.mkAtom("SO_RCVBUF"), m.mkNum(rcvBuf)];
    Value nMap = m.mkCtor("FMap", null, nSlots[]);
    int[1] ids = [strId("n")];
    Value[1] vs = [nMap];
    return m.mkCtor("", ids[], vs[]);
}

private Value rcvSock(ref Model m, ulong rcvNxt, ulong rcvAdv, size_t rcvqLen) @nogc nothrow
{
    Value cb = m.initialCb();
    cb = m.recSet(cb, "rcv_nxt", m.mkNum(rcvNxt));
    cb = m.recSet(cb, "rcv_adv", m.mkNum(rcvAdv));
    int[2] ids = [strId("cb"), strId("rcvq")];
    Value[2] vs = [cb, m.mkZeroOctets(rcvqLen)];
    return m.mkCtor("", ids[], vs[]);
}

@("calculate_bsd_rcv_wnd orders rcv_adv and rcv_nxt mod 2^32")
unittest
{
    Model m;
    m.setup("FreeBSD_4_6_RELEASE");
    Value sf = rcvSf(m, 100); // SO_RCVBUF = 100 octets

    // Wrapped receive space: rcv_adv sits 32 octets ahead of rcv_nxt.
    // 90 queued bytes leave 10 under the buffer; the window is max(32, 10).
    // The old raw >= guard returned unknown here.
    Value sock = rcvSock(m, 0xFFFF_FFF0u, 0x0000_0010u, 90);
    Value[2] ca = [sf, sock];
    Value r = m.atom("calculate_bsd_rcv_wnd", ca[]);
    assert(r.kind == Value.Kind.num && r.num == 32);

    // Plain order: the sequence-space advance 1100-1000 = 100 wins
    // over the buffer headroom 100-90 = 10.
    Value sock2 = rcvSock(m, 1000, 1100, 90);
    Value[2] ca2 = [sf, sock2];
    r = m.atom("calculate_bsd_rcv_wnd", ca2[]);
    assert(r.kind == Value.Kind.num && r.num == 100);
}

// ---------------------------------------------------------------------------
// tcp_output_really: modular ordering across the 2^32 wrap
// ---------------------------------------------------------------------------

@("tcp_output_really advances snd_max and timers mod 2^32")
unittest
{
    Model m;
    m.setup("FreeBSD_4_6_RELEASE");
    m.now = 50;

    // Send space: snd_una = 0xFFFF_FFE0, snd_nxt = snd_max = 0xFFFF_FFFE,
    // 32 bytes queued (30 in flight, 2 unsent), 4096-octet window.
    static immutable ubyte[30] Q1 = 'a';
    static immutable ubyte[2] Q2 = ['b', 'c'];
    Value cb = m.initialCb();
    cb = m.recSet(cb, "snd_una", m.mkNum(0xFFFF_FFE0u));
    cb = m.recSet(cb, "snd_max", m.mkNum(0xFFFF_FFFEu));
    cb = m.recSet(cb, "snd_nxt", m.mkNum(0xFFFF_FFFEu));
    cb = m.recSet(cb, "iss", m.mkNum(100));
    cb = m.recSet(cb, "snd_wnd", m.mkNum(4096));
    cb = m.recSet(cb, "snd_cwnd", m.mkNum(4096));
    cb = m.recSet(cb, "rcv_nxt", m.mkNum(500));
    cb = m.recSet(cb, "rcv_adv", m.mkNum(500 + 57_344));

    int[8] tcpIds = [
        strId("st"), strId("cb"), strId("lis"), strId("sndq"), strId("sndurp"),
        strId("rcvq"), strId("rcvurp"), strId("iobc")
    ];
    Value[8] tcpArgs = [
        m.mkAtom("ESTABLISHED"), cb, m.none(), m.mkOctets(Q1[], Q2[]),
        m.none(), m.mkList(null), m.none(), m.mkAtom("NO_OOBDATA")
    ];
    Value tcpSock = m.mkCtor("TCP_Sock", tcpIds[], tcpArgs[]);

    Value[1] fidA = [m.mkNum(0)];
    Value[1] prA = [tcpSock];
    int[10] sockIds = [
        strId("fid"), strId("sf"), strId("is1"), strId("ps1"), strId("is2"),
        strId("ps2"), strId("es"), strId("cantsndmore"), strId("cantrcvmore"),
        strId("pr")
    ];
    Value[10] sockArgs = [
        m.some(m.mkCtor("FID", null, fidA[])),
        m.sfDefault(m.mkAtom("FreeBSD_4_6_RELEASE"),
                m.mkAtom("SOCK_STREAM")), m.some(mkIp(m, 0x0A00_0001u)),
        m.some(m.mkNum(2000)), m.some(mkIp(m, 0x0A00_0002u)),
        m.some(m.mkNum(80)), m.none(), Value.tru(), Value.fls(),
        m.mkCtor("TCP_PROTO", null, prA[])
    ];
    Value sock = m.mkCtor("Sock", sockIds[], sockArgs[]);

    Value[5] oa = [
        m.mkAtom("FreeBSD_4_6_RELEASE"), Value.fls(), m.mkNum(50),
        m.fields[HostField.ifds], sock
    ];
    Value r = m.atom("tcp_output_really", oa[]);
    assert(r.kind != Value.Kind.unknown);

    // The emitted segment: tail 2 bytes with PSH, FIN at the last sequence,
    // wrapped snd_nxt + 1 into the low sequence space.
    Value outsegs = m.it.pool[r.seqStart + 1];
    Value msg = m.it.pool[outsegs.seqStart];
    Value segV = m.it.pool[msg.seqStart];
    assert(m.recGet(segV, "seq").num == 0xFFFF_FFFEu);
    assert(m.recGet(segV, "ack").num == 500);
    assert(m.recGet(segV, "win").num == 57_344);
    assert(m.recGet(segV, "FIN").kind == Value.Kind.true_);
    assert(m.recGet(segV, "PSH").kind == Value.Kind.true_);
    Value data = m.recGet(segV, "data");
    assert(data.seqLen == 2);
    assert(m.listAt(data, 0).num == 'b' && m.listAt(data, 1).num == 'c');

    // Post-output bookkeeping must follow sequence-space order. The raw
    // unsigned > kept snd_max at 0xFFFF_FFFE and skipped both timers,
    // because snd_nxt2 = (0xFFFF_FFFE + 2 + 1) mod 2^32 = 1 compares
    // below 0xFFFF_FFFE as plain unsigned.
    Value sockP = m.it.pool[r.seqStart];
    Value cbP = m.cbOf(sockP);
    assert(m.recGet(cbP, "snd_nxt").num == 1);
    assert(m.recGet(cbP, "snd_max").num == 1);
    assert(!m.isNoneOpt(m.recGet(cbP, "tt_rexmt"))); // outstanding data
    assert(!m.isNoneOpt(m.recGet(cbP, "t_rttseg"))); // new segment measured
    assert(m.recGet(cbP, "rcv_adv").num == 500 + 57_344);

    // First FIN moves ESTABLISHED to FIN_WAIT_1.
    Value tcpP = m.tcpSockOf(sockP);
    assert(m.recGet(tcpP, "st").kind == Value.Kind.atom);
    assert(m.recGet(tcpP, "st").text == "FIN_WAIT_1");
}

// ---------------------------------------------------------------------------
// Fixed-size helper arrays: overflow reports unknown and keeps state intact
// ---------------------------------------------------------------------------

@("map, cons, append, and record helpers refuse overflow as unknown")
unittest
{
    Model m;
    m.setup("FreeBSD_4_6_RELEASE");

    // A 256-pair map already fills the 512-slot mapSet staging array, so
    // inserting a new key has no room. A 257-pair map also overflows
    // mapDel, whose slots hold at most the input pairs.
    Value[512] big;
    Value[514] over;
    foreach (i; 0 .. 256)
    {
        big[2 * i] = m.mkNum(i);
        big[2 * i + 1] = m.mkNum(i);
    }
    over[0 .. 512] = big[];
    over[512] = m.mkNum(1000);
    over[513] = m.mkNum(1001);
    Value m256 = m.mkCtor("FMap", null, big[]);
    Value m257 = m.mkCtor("FMap", null, over[]);

    // Lists at the :: and ::: limits.
    Value[64] l64;
    Value[65] l65;
    foreach (i; 0 .. 64)
        l64[i] = m.mkNum(i);
    foreach (i; 0 .. 65)
        l65[i] = m.mkNum(i);
    Value list64 = m.mkList(l64[]);
    Value list65 = m.mkList(l65[]);

    // A record at the recSet limit: 128 fields, one slot beyond the array.
    int[128] fldIds;
    Value[128] fldVals;
    foreach (i; 0 .. 128)
    {
        fldIds[i] = strId("up");
        fldVals[i] = m.mkNum(i);
    }
    Value rec128 = m.mkCtor("", fldIds[], fldVals[]);

    // Overflow paths run before any pool write.
    immutable uint sp0 = m.it.sp;
    Value[3] updA = [m256, m.mkNum(9999), m.mkNum(7)];
    assert(m.atom("FUPDATE", updA[]).kind == Value.Kind.unknown); // mapSet
    Value[2] delA = [m257, m.mkNum(0)];
    assert(m.atom("DOMSUB", delA[]).kind == Value.Kind.unknown); // mapDel
    Value[2] consA = [m.mkNum(1), list64];
    assert(m.atom("::", consA[]).kind == Value.Kind.unknown); // cons
    Value[2] appA = [list64, list65];
    assert(m.atom(":::", appA[]).kind == Value.Kind.unknown); // append
    assert(m.recSet(rec128, "up", m.mkNum(0)).kind == Value.Kind.unknown); // recSet
    assert(m.it.sp == sp0); // no pool write happened

    // The maps are still intact and usable after the refused calls.
    assert(m.mapGet(m256, m.mkNum(7)).num == 7);
    Value[2] delB = [m256, m.mkNum(0)];
    Value del = m.atom("DOMSUB", delB[]); // 512 slots fit exactly
    assert(m.isMap(del) && del.seqLen == 510);
    assert(!m.mapHas(del, m.mkNum(0)));
    Value[2] appB = [list64, list64];
    Value app = m.atom(":::", appB[]); // 128 elements fit exactly
    assert(m.isList(app) && app.seqLen == 128);
}
