/**
 * Shim-to-model output bridge (ticket 531cc82d4b).
 *
 * The POSIX shim's established-state output arms (keep-alive probe,
 * zero-window persist probe, and ACK/PSH data flush) no longer build
 * segments from hand-written BSD rules. Instead the shim snapshots the
 * socket, and this module runs the snapshot through the synthesized
 * model output relations: tcp_output_really (TCP1_auxFns.lem 1718)
 * computes the segment, and enqueue_or_fail_sock (TCP1_auxFns.lem
 * 2074) routes it and enqueues it on the out queue. The segment that
 * reaches the wire is the model's segment.
 *
 * The model only computes. The shim's transport still frames and
 * sends the result, so ARP and transmit bookkeeping stay single-shot.
 *
 * Scope: the model's output function only emits post-SYN segments
 * (SYN and RST are never set by tcp_output_really). The handshake,
 * close, reset, and RTO retransmit arms stay in the shim sequencer
 * until the model rules that cover them are synthesized.
 *
 * License: distributed under the terms in LICENSE.
 */

module netkraft.net.tcp.model_output;

import netkraft.meta.compiler;
import netkraft.net.tcp;
import netkraft.net.wire.headers : TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TCP_URG;

@trusted @nogc nothrow:

/// The shim's pinned segment MSS: the model's cb.t_maxseg.
enum POSIX_TCP_MSS_BYTES = 1460;

/// One established-state output segment produced by the model
/// relations, in the shape the shim's frame builder consumes.
struct ModelSegment
{
    uint seq; /// model snd_nxt' (TCP1_auxFns.lem 1814)
    uint ack; /// model rcv_nxt
    ubyte flags; /// wire flag bits (the model sets ACK, PSH, FIN only)
    ushort win; /// scaled receive-window advertisement
    ubyte[POSIX_TCP_MSS_BYTES] data; /// payload bytes from the model sendq
    size_t dataLen; /// count of data bytes
}

/// BSD state snapshot of one established shim slot, as the model
/// needs it. The shim owns the counters; the bridge never writes back.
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

/// The reusable model interpreter for shim output dispatch. One call
/// rebuilds the whole host state, so no slot data survives between
/// calls; the pool and field-name arenas restart at each call.
private __gshared Model bridge;

/// Run the model output relations over one snapshot. Returns true
/// with the model segment filled in when the segment routes and
/// enqueues; false when the model drops it (no route, loopback on a
/// BSD host) or a premise could not be resolved.
bool modelOutputSegment(ref const ModelSockState q, out ModelSegment seg)
{
    seg = ModelSegment.init;
    if (q.rcvBuf < q.rcvWnd || q.tMaxseg == 0)
        return false;

    auto m = &bridge;
    m.setup("FreeBSD_4_6_RELEASE"); // fresh host fields
    m.it.sp = 0; // rebuild from an empty pool every call
    m.it.nameSp = 0; // re-intern the per-call field names

    immutable ulong lip = ipWord(q.localIp);
    immutable ulong pip = ipWord(q.peerIp);
    immutable ulong mask = ipWord(q.netmask);

    // tcpcb: the model's fresh BSD control block with the shim's
    // counters overlaid. Everything the output function reads is a
    // field here (TCP1_auxFns.lem 1723-1749).
    Value cb = m.atom("initial_cb", null);
    if (cb.kind != Value.Kind.ctor)
        return false;
    static immutable string[10] OVER = [
        "iss", "snd_una", "snd_nxt", "snd_max", "snd_wnd", "rcv_nxt",
        "rcv_adv", "rcv_wnd", "t_maxseg", "last_ack_sent"
    ];
    Value[10] over = [
        m.mkNum(q.iss), m.mkNum(q.sndUna), m.mkNum(q.sndNxt),
        m.mkNum(q.sndNxt), m.mkNum(q.sndWnd), m.mkNum(q.rcvNxt),
        m.mkNum(q.rcvNxt + q.rcvWnd), m.mkNum(q.rcvWnd), m.mkNum(q.tMaxseg),
        m.mkNum(q.rcvNxt)
    ];
    foreach (k, f; OVER)
    {
        cb = m.recSet(cb, f, over[k]);
        if (cb.kind == Value.Kind.unknown)
            return false;
    }

    // Socket flags in record form: the receive buffer is the shim's
    // receive ring, the boolean and time flags stay empty (the
    // sockflags record of TCP1_preHostTypes.lem 132).
    Value[2] rb = [m.mkAtom("SO_RCVBUF"), m.mkNum(q.rcvBuf)];
    enum string[3] sfFields = ["b1", "n", "t"];
    int[3] sfIds;
    foreach (k, f; sfFields)
        sfIds[k] = strId(f);
    Value[3] sfArgs;
    sfArgs[0] = m.mkCtor("FMap", null, null);
    sfArgs[1] = m.mkCtor("FMap", null, rb[]);
    sfArgs[2] = m.mkCtor("FMap", null, null);
    Value sf = m.mkCtor("", sfIds, sfArgs[]);

    // Send and receive queues. The sendq holds every octet from
    // snd_una on (TCP1_auxFns.lem 1751: data' = DROP flight sndq);
    // the receiveq stands for the bytes pending in the ring, and
    // only its length is read (calculate_bsd_rcv_wnd, auxFns 445).
    // The octets push straight into the model pool: a staging array
    // here would put ~100 KB on the caller stack, and the Unikraft
    // thread stacks are 64 KB.
    Value sndqV = m.mkOctets(q.sndq, q.sndq2);
    if (sndqV.kind == Value.Kind.unknown)
        return false; // the model pool is exhausted
    uint held = q.rcvBuf - q.rcvWnd;
    Value rcvqV = m.mkZeroOctets(held);
    if (rcvqV.kind == Value.Kind.unknown)
        return false; // the model pool is exhausted

    enum string[8] tcpFields = [
            "st", "cb", "lis", "sndq", "sndurp", "rcvq", "rcvurp", "iobc"
        ];
    int[8] tcpIds;
    foreach (k, f; tcpFields)
        tcpIds[k] = strId(f);
    Value[8] tcpArgs;
    tcpArgs[0] = m.mkAtom("ESTABLISHED");
    tcpArgs[1] = cb;
    tcpArgs[2] = m.none();
    tcpArgs[3] = sndqV;
    tcpArgs[4] = m.none();
    tcpArgs[5] = rcvqV;
    tcpArgs[6] = m.none();
    tcpArgs[7] = m.none();
    Value tcpSock = m.mkCtor("", tcpIds, tcpArgs[]);

    // The socket record (TCP1_hostTypes.lem Sock): fully bound quad,
    // no error, no half-close (the shim checks these before dispatch).
    enum string[10] sockFields = [
            "fid", "is1", "is2", "ps1", "ps2", "sf", "es", "cantsndmore",
            "cantrcvmore", "pr"
        ];
    int[10] sockIds;
    foreach (k, f; sockFields)
        sockIds[k] = strId(f);
    Value[10] sockArgs;
    sockArgs[0] = someVal(m, oneCtor(m, "FID", m.mkNum(0)));
    sockArgs[1] = someVal(m, oneCtor(m, "IP", m.mkNum(lip)));
    sockArgs[2] = someVal(m, oneCtor(m, "IP", m.mkNum(pip)));
    sockArgs[3] = someVal(m, oneCtor(m, "Port", m.mkNum(q.localPort)));
    sockArgs[4] = someVal(m, oneCtor(m, "Port", m.mkNum(q.peerPort)));
    sockArgs[5] = sf;
    sockArgs[6] = m.none();
    sockArgs[7] = Value.fls();
    sockArgs[8] = Value.fls();
    sockArgs[9] = oneCtor(m, "TCP_PROTO", tcpSock);
    Value sock = m.mkCtor("", sockIds, sockArgs[]);

    // Interface and route tables in the shape the pinned timer traces
    // use: one up interface owning the local address, one host route
    // to the peer (test_outroute, TCP1_preHostTypes.lem 552).
    Value[1] ipa = [oneCtor(m, "IP", m.mkNum(lip))];
    Value ipset = m.mkList(ipa[]);
    enum string[4] ifFields = ["ipset", "netmask", "primary", "up"];
    int[4] ifIds;
    foreach (k, f; ifFields)
        ifIds[k] = strId(f);
    Value[4] ifv = [
        ipset, oneCtor(m, "NETMASK", m.mkNum(mask)),
        oneCtor(m, "IP", m.mkNum(lip)), Value.tru()
    ];
    // ifds is a map from interface id to interface record, exactly the
    // shape the pinned traces pin: (M (P (ETH 0) (R ...))).
    Value[2] ifkv = [oneCtor(m, "ETH", m.mkNum(0)), m.mkCtor("", ifIds, ifv[])];
    Value ifds = m.mkCtor("FMap", null, ifkv[]);
    enum string[3] rtFields = ["destination_ip", "destination_netmask", "ifid"];
    int[3] rtIds;
    foreach (k, f; rtFields)
        rtIds[k] = strId(f);
    Value[3] rtv = [
        oneCtor(m, "IP", m.mkNum(pip)),
        oneCtor(m, "NETMASK", m.mkNum(0xFFFF_FFFFUL)),
        oneCtor(m, "ETH", m.mkNum(0))
    ];
    Value[1] rtr = [m.mkCtor("", rtIds, rtv[])];
    Value rttab = m.mkList(rtr[]);

    Value[2] socksKv = [oneCtor(m, "SID", m.mkNum(0)), sock];
    m.fields[HostField.socks] = m.mkCtor("FMap", null, socksKv[]);
    m.fields[HostField.ifds] = ifds;
    m.fields[HostField.rttab] = rttab;
    m.fields[HostField.ticks] = m.mkNum(q.nowMs);
    Value oq = m.mkList(null);
    m.fields[HostField.oq] = oq;

    Value arch = m.mkAtom("FreeBSD_4_6_RELEASE");

    // Relation 1: the BSD output function computes (sock', outsegs).
    Value[5] oa = [
        arch, q.probe ? Value.tru(): Value.fls(), m.mkNum(q.nowMs), ifds, sock
    ];
    Value r1 = m.atom("tcp_output_really", oa[]);
    Value sockOut = pairAt(r1, m, 0), outsegs = pairAt(r1, m, 1);
    if (sockOut.kind == Value.Kind.unknown || outsegs.kind == Value.Kind.unknown)
        return false;

    // Relation 2: routing and enqueueing (rcvdsyn = F: the shim's
    // output arms run on established sockets, never on a SYN
    // receipt). The pair carries the rolled-back cb' and the queue.
    Value[8] ea = [Value.fls(), arch, rttab, ifds, outsegs, oq, sock, sockOut];
    Value r2 = m.atom("enqueue_or_fail_sock", ea[]);
    Value oqPrime = pairAt(r2, m, 1);
    if (!m.it.listShape(oqPrime) || oqPrime.seqLen != 1)
        return false; // the model dropped the segment

    // Extract the TCP segment from the enqueued message.
    if (!m.it.listShape(outsegs) || outsegs.seqLen != 1)
        return false;
    Value msg = m.it.pool[outsegs.seqStart];
    if (msg.kind != Value.Kind.ctor || msg.text != "TCP" || msg.seqLen != 1)
        return false;
    Value segV = m.it.pool[msg.seqStart];
    return fillSegment(m, segV, seg);
}

/// Copy the model segment record into the wire-shaped output. Every
/// flag the record leaves unset stays clear; unknown fields fail the
/// dispatch rather than guess.
private bool fillSegment(Model* m, Value segV, out ModelSegment seg)
{
    Value seq = m.recGet(segV, "seq"), ack = m.recGet(segV, "ack");
    Value win = m.recGet(segV, "win"), data = m.recGet(segV, "data");
    if (seq.kind != Value.Kind.num || ack.kind != Value.Kind.num || win.kind != Value.Kind.num)
        return false;
    seg.seq = cast(uint) seq.num;
    seg.ack = cast(uint) ack.num;
    seg.win = cast(ushort) win.num;
    seg.flags = 0;
    if (m.recGet(segV, "ACK").kind == Value.Kind.true_)
        seg.flags |= TCP_ACK;
    if (m.recGet(segV, "PSH").kind == Value.Kind.true_)
        seg.flags |= TCP_PSH;
    if (m.recGet(segV, "FIN").kind == Value.Kind.true_)
        seg.flags |= TCP_FIN;
    if (m.recGet(segV, "RST").kind == Value.Kind.true_)
        seg.flags |= TCP_RST;
    if (m.recGet(segV, "SYN").kind == Value.Kind.true_)
        seg.flags |= TCP_SYN;
    if (m.recGet(segV, "URG").kind == Value.Kind.true_)
        seg.flags |= TCP_URG;
    if (!m.it.listShape(data))
        return false;
    if (data.seqLen > seg.data.length)
        return false;
    foreach (k; 0 .. data.seqLen)
    {
        Value b = m.it.pool[data.seqStart + k];
        if (b.kind != Value.Kind.num || b.num > 255)
            return false;
        seg.data[k] = cast(ubyte) b.num;
    }
    seg.dataLen = data.seqLen;
    return true;
}

/// Big-endian IPv4 address as a model nat.
private ulong ipWord(const(ubyte)[4] ip) pure @nogc nothrow
{
    return (cast(ulong) ip[0] << 24) | (cast(ulong) ip[1] << 16) | (cast(ulong) ip[2] << 8) | ip[3];
}

/// Wrap a value in Some (the socket record's option fields).
private Value someVal(Model* m, Value v) @nogc nothrow
{
    Value[1] a = [v];
    return m.mkCtor("Some", null, a[]);
}

/// One-argument constructor value (the model's option and address
/// wrappers: FID, IP, Port, NETMASK, ETH, SID, TCP, TCP_PROTO).
private Value oneCtor(Model* m, string nm, Value arg) @nogc nothrow
{
    Value[1] a = [arg];
    return m.mkCtor(nm, null, a[]);
}

/// Element k of a model pair value.
private Value pairAt(Value p, Model* m, uint k) @nogc nothrow
{
    if (p.kind != Value.Kind.ctor && p.kind != Value.Kind.seq)
        return Value.unknownV();
    if (p.seqLen != 2 || k >= 2)
        return Value.unknownV();
    return m.it.pool[p.seqStart + k];
}
