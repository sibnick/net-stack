// Over-MSS transmit regressions for ticket b6e694596f.
//
// On the go-httpbin and nginx sample shapes (posix bridge sink over a
// NetdevShim staging ring) every app response over one MSS stalled:
// the guest ACKed and processed the request, built the response, then
// sent zero wire bytes forever. TSO4 was negotiated, so flushSegment
// merged the release into one GSO frame of up to two segments. The
// GlueFlush sink contract carries only the checksum seed (samples
// claim it with takeTxChecksumSeed), and NetdevShim refuses frames
// over its 2048-byte staging slot. A frame over that cap was refused,
// held in the bridge hold slot (3072 bytes, so it fitted), and
// committed. The hold could never drain, and its wire-order rule then
// refused every later frame: data, retransmits, ACKs, FIN, RST. A
// merged frame at or below 2048 bytes went out unmarked with a
// first-segment-only checksum seed: the peer dropped the corrupt
// frame and the same stall followed. [Ticket b6e694596f]
//
// The fix gates GSO merging on the emit sink: a table delivers GSO
// frames only when its sink declares GSO acceptance at registration,
// and never merges when the sink cannot carry a GSO mark. These tests
// drive the POSIX bridge into a real NetdevShim on a mock driver that
// reports TSO4 (the QEMU virtio-net shape). They pin:
//   1. an over-MSS bridge write reaches the wire as plain segments,
//      within one MSS each, with valid checksums, and never parks in
//      the bridge hold;
//   2. the peer ACK drives the next plain segment; the whole release
//      moves in order;
//   3. a sink registered as GSO-capable still receives one merged GSO
//      frame per release, with the mark intact (the tfb-ena shape).
module netkraft.over_mss_tx;

import core.stdc.stdlib : free, malloc;
import core.stdc.string : memcpy;

import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.net.wire.checksum : internetChecksum, tcpChecksum;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPV4_HLEN_MIN, IPPROTO_TCP,
    Ipv4Header, TCP_ACK, TCP_FIN, TCP_HLEN_MIN, TCP_PSH, TCP_SYN, TcpHeader,
    writeEthHeader, writeIpv4Header, writeTcpHeader;
import netkraft.net.wire.slice : MutPacketSlice;
import netkraft.plat.unikraft.alloc : UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : GSO_FRAME_MAX, NetdevShim, NetdevStatus,
    UK_NETDEV_F_PARTIAL_CSUM, UK_NETDEV_F_TSO4,
    UK_NETDEV_STATUS_SUCCESS, UkHwAddr, UkNetbuf, UkNetdevConf, UkNetdevInfo, UkNetdevOps;
import netkraft.posix.shard : SocketShard;
import netkraft.posix.socket : POSIX_TCP_MSS, bridgeBind, bridgeConnect,
    bridgeCreate, bridgeSendTo, hasPosixTxHold, resetPosixBridge, TxOffloadMark;
import netkraft.proto.types : TcpState;

@safe @nogc nothrow:

private enum ushort PEER_PORT = 8099;
private enum int BRIDGE_INPROGRESS = -115; // -E_INPROGRESS, socket.d
private enum ubyte TAG = 0xC3; // first payload byte of every test octet
private immutable ubyte[4] GUEST_IP = [10, 0, 2, 15];
private immutable ubyte[4] PEER_IP = [10, 0, 2, 2];
private immutable ubyte[4] NETMASK = [255, 255, 255, 0];
private immutable ubyte[6] GUEST_MAC = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
private immutable ubyte[6] PEER_MAC = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];

// ---------------------------------------------------------------------------
// Mock device: keeps every accepted frame for wire-truth assertions.
// ---------------------------------------------------------------------------

private struct FrameRec
{
    size_t len;
    ubyte[3072] bytes; // holds one GSO frame plus margin
}

private struct GsoRec
{
    size_t len;
    TxOffloadMark mark;
    uint seq;
}

private struct MockDev
{
    bool started;
    size_t allocs;
    size_t frees;
    size_t accepted;
    FrameRec[32] wire;

    size_t live() const @safe @nogc nothrow
    {
        return allocs - frees;
    }

    /// Count of accepted frames that carry payload tagged TAG.
    size_t dataFrames() const @safe @nogc nothrow
    {
        size_t n;
        foreach (i; 0 .. accepted < wire.length ? accepted : wire.length)
            if (payloadLenOf(wire[i]) > 0 && firstByteOf(wire[i]) == TAG)
                n += 1;
        return n;
    }

    /// Total tagged payload octets accepted.
    size_t payloadBytes() const @safe @nogc nothrow
    {
        size_t n;
        foreach (i; 0 .. accepted < wire.length ? accepted : wire.length)
            if (payloadLenOf(wire[i]) > 0 && firstByteOf(wire[i]) == TAG)
                n += payloadLenOf(wire[i]);
        return n;
    }

    /// Largest tagged TCP payload accepted in one frame.
    size_t maxPayload() const @safe @nogc nothrow
    {
        size_t m;
        foreach (i; 0 .. accepted < wire.length ? accepted : wire.length)
        {
            if (payloadLenOf(wire[i]) > 0 && firstByteOf(wire[i]) == TAG && payloadLenOf(wire[i]) > m)
                m = payloadLenOf(wire[i]);
        }
        return m;
    }

    /// True when every accepted tagged frame carries a valid IPv4 and
    /// TCP checksum. The fixtures run with checksum offload off, so
    /// each frame must carry its full software checksum.
    bool checksumsValid() const @trusted @nogc nothrow
    {
        foreach (i; 0 .. accepted < wire.length ? accepted : wire.length)
        {
            const(ubyte)[] f = wire[i].bytes[0 .. wire[i].len];
            if (payloadLenOf(wire[i]) == 0 || firstByteOf(wire[i]) != TAG)
                continue;
            immutable size_t l3 = ETH_HLEN;
            immutable size_t ihl = cast(size_t)(f[l3] & 0xF) * 4;
            immutable size_t l4 = l3 + ihl;
            if (internetChecksum(f[l3 .. l3 + ihl]) != 0) // a correct header sums to zero
                return false;
            ubyte[4] sip = srcOf(wire[i]);
            ubyte[4] dip = dstOf(wire[i]);
            immutable ushort field = (cast(ushort) f[l4 + 16] << 8) | f[l4 + 17];
            // Recompute with the field zeroed: that is how the builder
            // computed the value it wrote.
            ubyte[3072] copy = wire[i].bytes;
            copy[l4 + 16] = 0;
            copy[l4 + 17] = 0;
            if (tcpChecksum(sip, dip, copy[l4 .. wire[i].len]) != field)
                return false;
        }
        return true;
    }

    /// True when the tagged frames on the wire carry seqs start,
    /// start+1460, start+2920, ... in order, exactly covering total.
    bool seqsContiguousFrom(uint start, size_t total) const @trusted @nogc nothrow
    {
        size_t covered;
        size_t seen = accepted < wire.length ? accepted : wire.length;
        foreach (i; 0 .. seen)
        {
            immutable size_t pay = payloadLenOf(wire[i]);
            if (pay == 0 || firstByteOf(wire[i]) != TAG)
                continue;
            if (seqOf(wire[i]) != start + covered)
                return false;
            covered += pay;
        }
        return covered == total;
    }

    /// Flags of the last tagged frame.
    ubyte lastFlags() const @safe @nogc nothrow
    {
        size_t seen = accepted < wire.length ? accepted : wire.length;
        foreach_reverse (i; 0 .. seen)
        {
            if (payloadLenOf(wire[i]) > 0 && firstByteOf(wire[i]) == TAG)
                return flagsOf(wire[i]);
        }
        return 0;
    }
}

private size_t payloadLenOf(const ref FrameRec r) @safe @nogc nothrow pure
{
    if (r.len < ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN)
        return 0;
    immutable size_t l3 = ETH_HLEN;
    immutable size_t ihl = cast(size_t)(r.bytes[l3] & 0xF) * 4;
    immutable size_t l4 = l3 + ihl;
    immutable size_t thlen = cast(size_t)(r.bytes[l4 + 12] >> 4) * 4;
    return r.len > l4 + thlen ? r.len - (l4 + thlen) : 0;
}

private ubyte firstByteOf(const ref FrameRec r) @safe @nogc nothrow pure
{
    immutable size_t pay = payloadLenOf(r);
    return pay > 0 ? r.bytes[r.len - pay] : 0;
}

private uint seqOf(const ref FrameRec r) @safe @nogc nothrow pure
{
    immutable size_t l4 = ETH_HLEN + cast(size_t)(r.bytes[ETH_HLEN] & 0xF) * 4;
    return (cast(uint) r.bytes[l4 + 4] << 24) | (
            cast(uint) r.bytes[l4 + 5] << 16) | (cast(uint) r.bytes[l4 + 6] << 8) | r.bytes[l4 + 7];
}

private ubyte flagsOf(const ref FrameRec r) @safe @nogc nothrow pure
{
    immutable size_t l4 = ETH_HLEN + cast(size_t)(r.bytes[ETH_HLEN] & 0xF) * 4;
    return r.bytes[l4 + 13];
}

private ubyte[4] srcOf(const ref FrameRec r) @safe @nogc nothrow pure
{
    return r.bytes[ETH_HLEN + 12 .. ETH_HLEN + 16];
}

private ubyte[4] dstOf(const ref FrameRec r) @safe @nogc nothrow pure
{
    return r.bytes[ETH_HLEN + 16 .. ETH_HLEN + 20];
}

private __gshared MockDev dev;
private __gshared NetdevShim shim;
private __gshared SocketShard* activeShard;
// Frames taken by the GSO-capable sink (the tfb-ena shape).
private __gshared GsoRec[16] gsoWire;
private __gshared size_t gsoAccepted;

static int mInfoGet(void* d, UkNetdevInfo* info) @system @nogc nothrow
{
    cast(void) d;
    info.maxRxQueues = 1;
    info.maxTxQueues = 1;
    info.maxMtu = 1500;
    info.ioAlign = 8;
    // The QEMU virtio-net shape on the samples rig: partial checksum
    // plus TSO4 negotiated. [Ticket f68a61f8b4, 81e97e63fb]
    info.features = UK_NETDEV_F_PARTIAL_CSUM | UK_NETDEV_F_TSO4;
    return 0;
}

static int mConfigure(void* d, const(UkNetdevConf)* conf) @system @nogc nothrow
{
    cast(void) d;
    cast(void) conf;
    return 0;
}

static int mQueueConf(void* d, ushort qid, ushort nbDesc, void* allocator) @system @nogc nothrow
{
    cast(void) d;
    cast(void) qid;
    cast(void) nbDesc;
    cast(void) allocator;
    return 0;
}

static int mStart(void* d) @system @nogc nothrow
{
    (cast(MockDev*) d).started = true;
    return 0;
}

static int mHwaddrGet(void* d, UkHwAddr* address) @system @nogc nothrow
{
    cast(void) d;
    UkHwAddr mac;
    mac.addrBytes = GUEST_MAC;
    *address = mac;
    return 1;
}

static ushort mMtuGet(void* d) @system @nogc nothrow
{
    cast(void) d;
    return 1500;
}

static UkNetbuf* mAllocNetbuf(void* d, void* allocator, size_t len,
        ushort headroom, ushort alignment) @system @nogc nothrow
{
    cast(void) alignment;
    cast(void) allocator;
    auto m = cast(MockDev*) d;
    auto nb = cast(MockBuf*) malloc(MockBuf.sizeof);
    if (nb is null)
        return null;
    void* raw = malloc(len + headroom + 1);
    if (raw is null)
    {
        free(nb);
        return null;
    }
    m.allocs += 1;
    nb.data = (cast(ubyte*) raw) + headroom;
    nb.allocBase = raw;
    nb.len = 0;
    return cast(UkNetbuf*) nb;
}

private struct MockBuf
{
    void* data;
    void* allocBase;
    ushort len;
}

static void* mNetbufData(UkNetbuf* pkt) @system @nogc nothrow
{
    return (cast(MockBuf*) pkt).data;
}

static ushort mNetbufLength(UkNetbuf* pkt) @system @nogc nothrow
{
    return (cast(MockBuf*) pkt).len;
}

static void mSetNetbufLength(UkNetbuf* pkt, ushort len) @system @nogc nothrow
{
    (cast(MockBuf*) pkt).len = len;
}

static ubyte mNetbufFlags(UkNetbuf* pkt) @system @nogc nothrow
{
    cast(void) pkt;
    return 0;
}

static void mFreeNetbuf(void* d, UkNetbuf* pkt) @system @nogc nothrow
{
    auto m = cast(MockDev*) d;
    if (pkt is null)
        return;
    m.frees += 1;
    free((cast(MockBuf*) pkt).allocBase);
    free(cast(MockBuf*) pkt);
}

static int mRxOne(void* d, ushort qid, UkNetbuf** pkt) @system @nogc nothrow
{
    cast(void) d;
    cast(void) qid;
    *pkt = null;
    return 0;
}

static int mTxOne(void* d, ushort qid, UkNetbuf* pkt) @system @nogc nothrow
{
    cast(void) qid;
    auto m = cast(MockDev*) d;
    if (pkt is null || !m.started)
        return cast(int) NetdevStatus.errInvalid;
    auto b = cast(MockBuf*) pkt;
    const(ubyte)[] frame = (cast(ubyte*) b.data)[0 .. b.len];
    if (m.accepted < m.wire.length)
    {
        m.wire[m.accepted].len = frame.length;
        m.wire[m.accepted].bytes[0 .. frame.length] = frame[];
    }
    m.accepted += 1;
    mFreeNetbuf(d, pkt);
    return UK_NETDEV_STATUS_SUCCESS;
}

private UkNetdevOps mockOps() @trusted
{
    UkNetdevOps ops;
    ops.devHandle = &dev;
    ops.infoGetFn = &mInfoGet;
    ops.configureFn = &mConfigure;
    ops.rxqConfigureFn = &mQueueConf;
    ops.txqConfigureFn = &mQueueConf;
    ops.startFn = &mStart;
    ops.hwaddrGetFn = &mHwaddrGet;
    ops.mtuGetFn = &mMtuGet;
    ops.rxOneFn = &mRxOne;
    ops.txOneFn = &mTxOne;
    ops.allocNetbufFn = &mAllocNetbuf;
    ops.netbufDataFn = &mNetbufData;
    ops.netbufLengthFn = &mNetbufLength;
    ops.netbufSetLengthFn = &mSetNetbufLength;
    ops.netbufFlagsFn = &mNetbufFlags;
    ops.freeNetbufFn = &mFreeNetbuf;
    return ops;
}

/// Production-shape sink: consumes the table checksum seed and
/// stages through NetdevShim, exactly like glueFlush in the go-httpbin
/// and nginx samples. The shim caps every staged frame at 2048 bytes.
private int plainSink(const(ubyte)* data, size_t len) @trusted @nogc nothrow
{
    immutable bool seed = activeShard !is null && activeShard.table.takeTxChecksumSeed();
    return shim.stageAndKick(data[0 .. len], seed) ? 1 : 0;
}

/// GSO-capable sink: claims the full offload mark and records the
/// frame, like the tfb-ena bridge sink staging onto a NetdevQueue.
private int gsoSink(const(ubyte)* data, size_t len) @trusted @nogc nothrow
{
    if (activeShard is null || len > GSO_FRAME_MAX)
        return 0;
    immutable TxOffloadMark mark = activeShard.table.takeTxOffload();
    if (gsoAccepted < gsoWire.length)
    {
        GsoRec* g = &gsoWire[gsoAccepted];
        g.len = len;
        g.mark = mark;
        FrameRec tmp;
        tmp.len = len;
        tmp.bytes[0 .. len] = data[0 .. len];
        g.seq = seqOf(tmp);
    }
    gsoAccepted += 1;
    return 1;
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

private SocketShard* bringUp(const bool gsoCapable) @trusted
{
    dev = MockDev.init;
    gsoAccepted = 0;
    shim = NetdevShim.create(mockOps(), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(16, 16, 1, 1));
    assert(shim.start());

    resetPosixBridge();
    auto sh = cast(SocketShard*) malloc(SocketShard.sizeof);
    assert(sh !is null);
    static immutable SocketShard proto;
    memcpy(sh, &proto, SocketShard.sizeof);
    Ipv4Config cfg;
    cfg.localIp = GUEST_IP;
    cfg.netmask = NETMASK;
    cfg.gateway = PEER_IP;
    cfg.localMac = GUEST_MAC;
    // The samples enable both offloads from the negotiated device
    // features (tickets f68a61f8b4, 81e97e63fb). Checksum offload
    // stays off here so every wire frame carries a full software
    // checksum the assertions can verify.
    cfg.txSegmentOffload = true;
    assert((*sh).init(0, 1, cfg));
    sh.stack.arp.update(PEER_IP, PEER_MAC, 1);
    activeShard = sh;
    if (gsoCapable)
        assert(sh.registerWithBridge(&gsoSink, true));
    else
        assert(sh.registerWithBridge(&plainSink));
    return sh;
}

/// Builds one Ethernet/IPv4/TCP test frame with correct checksums.
private size_t makeTcpFrame(const ref ubyte[6] dstMac, const ref ubyte[6] srcMac,
        const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, ushort srcPort,
        ushort dstPort, uint seq, uint ack, ubyte flags, ushort window,
        const(ubyte)[] payload, ubyte[] frame)
{
    import netkraft.net.wire.endian : writeU16BE;

    immutable size_t tcpLen = TCP_HLEN_MIN + payload.length;
    immutable size_t totalLen = IPV4_HLEN_MIN + tcpLen;
    immutable size_t frameLen = ETH_HLEN + totalLen;
    if (frame.length < frameLen)
        return 0;

    EthHeader eth;
    eth.dstMac = dstMac;
    eth.srcMac = srcMac;
    eth.etherType(ETH_P_IP);

    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.totalLength(cast(ushort) totalLen);
    ip.ttl = 64;
    ip.protocol = IPPROTO_TCP;
    ip.srcAddr = srcIp;
    ip.dstAddr = dstIp;

    TcpHeader th;
    th.srcPort(srcPort);
    th.dstPort(dstPort);
    th.seqNum(seq);
    th.ackNum(ack);
    th.setDataOffset(cast(ubyte)(TCP_HLEN_MIN / 4));
    th.flags = flags;
    th.window(window);
    th.checksum(0);
    th.urgentPtr(0);

    auto fs = MutPacketSlice(frame[0 .. frameLen]);
    if (!writeEthHeader(fs, eth))
        return 0;
    if (!writeIpv4Header(fs, ip))
        return 0;
    immutable size_t tcpStart = ETH_HLEN + IPV4_HLEN_MIN;
    auto ts = MutPacketSlice(frame[tcpStart .. tcpStart + tcpLen]);
    if (!writeTcpHeader(ts, th))
        return 0;
    if (!ts.writeBytes(payload))
        return 0;

    ushort c = tcpChecksum(srcIp, dstIp, frame[tcpStart .. tcpStart + tcpLen]);
    writeU16BE(frame[tcpStart + 16 .. tcpStart + 18], c);
    ushort ipC = internetChecksum(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12], ipC);
    return frameLen;
}

/// connect() through the bridge and answer with a SYN,ACK from a
/// manual peer. Reports the iss.
private void connectEstablish(SocketShard* sh, int fd, ulong t0, ushort window, out uint iss) @trusted
{
    immutable int rc = bridgeConnect(fd, PEER_IP.ptr, PEER_PORT, t0);
    assert(rc == BRIDGE_INPROGRESS); // the SYN went out through the sink
    uint una, nxt, rcv;
    assert(sh.table.seqOf(fd, iss, una, nxt, rcv));
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, PEER_PORT,
            sh.table.localPortOf(fd), 40000, iss + 1, TCP_SYN | TCP_ACK, window, null, frame[]);
    assert(flen > 0);
    ubyte[1514] reply;
    sh.table.ingest(frame[0 .. flen], t0 + 1, reply[]);
    TcpState st;
    assert(sh.table.stateOf(fd, st) && st == TcpState.ESTABLISHED);
}

/// Delivers one bare ACK from the peer at peer seq 40001.
private void deliverAck(SocketShard* sh, int fd, uint ackVal, ulong nowMs) @trusted
{
    ubyte[1514] frame;
    size_t flen = makeTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, PEER_PORT,
            sh.table.localPortOf(fd), 40001, ackVal, TCP_ACK, 65535, null, frame[]);
    assert(flen > 0);
    ubyte[1514] reply;
    sh.table.ingest(frame[0 .. flen], nowMs, reply[]);
}

private struct SeqView
{
    uint iss;
    uint una;
    uint nxt;
    uint rcv;
}

private SeqView seqView(SocketShard* sh, int fd) @trusted
{
    SeqView v;
    assert(sh.table.seqOf(fd, v.iss, v.una, v.nxt, v.rcv));
    return v;
}

private int tcpSocket() @trusted
{
    immutable int fd = bridgeCreate(1); // SOCK_STREAM
    assert(fd >= 0);
    assert(bridgeBind(fd, GUEST_IP.ptr, 0) == 0);
    return fd;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

@("over-MSS bridge write on a plain sink: plain segments on the wire, no hold, ACK drives the rest")
@trusted unittest
{
    auto sh = bringUp(false);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fd = tcpSocket();
    uint iss;
    connectEstablish(sh, fd, 10, 65535, iss);

    // A full-ring (two-segment) write, the response shape that
    // stalled on the rig.
    ubyte[2048] payload;
    payload[] = TAG;
    assert(bridgeSendTo(fd, PEER_IP.ptr, PEER_PORT, payload.ptr,
            payload.length, 20) == payload.length);

    // Wire truth, part one: the first plain segment is on the device.
    // Pre-fix the merged frame was 2102 bytes, the shim refused it,
    // the hold slot took it, and nothing reached the wire at all.
    assert(dev.dataFrames() >= 1);
    assert(dev.payloadBytes() == POSIX_TCP_MSS);
    assert(dev.maxPayload() <= POSIX_TCP_MSS);
    assert(dev.checksumsValid());
    // The poison hold never forms on a plain sink: only plain frames
    // the sink can carry are built, so no over-cap frame is ever
    // staged, held, and committed.
    assert(!hasPosixTxHold(0));
    // Only the on-wire bytes are committed: one segment, not the
    // whole accepted ring run.
    assert(seqView(sh, fd).nxt == iss + 1 + POSIX_TCP_MSS);

    // The peer ACK drives the next plain segment (ticket 7aaa4d588c
    // rule: an ACK with queued bytes flushes). Pre-fix the hold
    // refused every frame behind it, so the rest never moved.
    deliverAck(sh, fd, iss + 1 + POSIX_TCP_MSS, 21);
    assert(dev.payloadBytes() == payload.length);
    assert(dev.maxPayload() <= POSIX_TCP_MSS);
    assert(dev.seqsContiguousFrom(iss + 1, payload.length));
    assert(dev.checksumsValid());
    assert(dev.lastFlags() & TCP_PSH); // the tail release carries PSH
    assert(!(dev.lastFlags() & TCP_FIN));
    assert(!hasPosixTxHold(0));
    assert(seqView(sh, fd).nxt == iss + 1 + payload.length);

    // The peer clears the connection state: nothing more goes out,
    // and no frame leaked through the sink.
    deliverAck(sh, fd, cast(uint)(iss + 1 + payload.length), 22);
    assert(dev.payloadBytes() == payload.length);
    assert(!shim.hasIoError());
    assert(dev.live() == 0);
}

@("over-MSS bridge write on a GSO-capable sink: one merged frame with the mark intact")
@trusted unittest
{
    auto sh = bringUp(true);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fd = tcpSocket();
    uint iss;
    connectEstablish(sh, fd, 10, 65535, iss);

    ubyte[2048] payload;
    payload[] = TAG;
    immutable size_t before = gsoAccepted; // the handshake rode the sink too
    assert(bridgeSendTo(fd, PEER_IP.ptr, PEER_PORT, payload.ptr,
            payload.length, 20) == payload.length);

    // The GSO-capable sink still gets one merged frame: the fix must
    // not cost tfb-ena its segmentation offload. The whole release
    // rides one frame, so the sequence space advances by all of it.
    assert(gsoAccepted == before + 1);
    assert(gsoWire[before].len == 54 + payload.length);
    assert(gsoWire[before].mark.gsoTcp4 && gsoWire[before].mark.gsoSize == POSIX_TCP_MSS);
    assert(gsoWire[before].seq == iss + 1);
    assert(!hasPosixTxHold(0));
    assert(seqView(sh, fd).nxt == iss + 1 + payload.length);
}
