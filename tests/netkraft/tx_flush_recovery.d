// Commit-after-accept regressions for ticket c2c1669fc1.
//
// On the tap lens without vhost (userspace QEMU TAP datapath, so
// delayed virtio-net TX completion), wrk at c256 answered about
// 0.015-0.036 percent of requests exactly 1.001 s late. Wire ground
// truth: the guest ACKed the client retransmit with its sequence
// already advanced by the response size, and the first response frame
// appeared only at the 1 s RTO floor with zero duplicates. Root
// cause: flushSegment committed snd_nxt when it built the frame, the
// bridge then dropped that frame whenever its one hold slot was busy
// and the sink refused, and only the minimum-RTO retransmit recovered
// the bytes.
//
// The fix defers the commit until the shard sink accepts the frame
// (commit-after-accept). These tests drive two established sockets
// through the POSIX bridge into a real NetdevShim on a mock driver
// that answers -EBUSY on demand. They pin:
//   1. a frame the busy sink refused never advances the sequence
//      space while nothing on the wire carries it;
//   2. the busy-retry clock re-drives the exact bytes within clock
//      ticks, without spending an RTO;
//   3. every committed frame reaches the wire exactly once, in order.
module netkraft.tx_flush_recovery;

import core.stdc.stdlib : free, malloc;
import core.stdc.string : memcpy;

import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.net.wire.checksum : internetChecksum, tcpChecksum;
import netkraft.net.wire.endian : writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPV4_HLEN_MIN, IPPROTO_TCP, Ipv4Header, TCP_ACK,
    TCP_HLEN_MIN, TCP_SYN, TcpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader;
import netkraft.net.wire.slice : MutPacketSlice;
import netkraft.plat.unikraft.alloc : UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : NetdevShim, NetdevStatus,
    UK_NETDEV_STATUS_SUCCESS, UkHwAddr, UkNetbuf, UkNetdevConf, UkNetdevInfo, UkNetdevOps;
import netkraft.plat.unikraft.ring : DEFAULT_RING_CAPACITY;
import netkraft.posix.shard : SocketShard;
import netkraft.posix.socket : bridgeBind, bridgeConnect, bridgeCreate,
    bridgeSendTo, flushPosixTxHold, hasPosixTxHold, resetPosixBridge;
import netkraft.proto.types : TcpState;

@safe @nogc nothrow:

private enum ushort PEER_PORT = 8099;
private enum int BRIDGE_INPROGRESS = -115; // -E_INPROGRESS, socket.d
private immutable ubyte[4] GUEST_IP = [10, 0, 2, 15];
private immutable ubyte[4] PEER_IP = [10, 0, 2, 2];
private immutable ubyte[4] NETMASK = [255, 255, 255, 0];
private immutable ubyte[6] GUEST_MAC = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
private immutable ubyte[6] PEER_MAC = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];

// ---------------------------------------------------------------------------
// Mock device: records every accepted frame, answers -EBUSY while busy.
// ---------------------------------------------------------------------------

private struct MockBuf
{
    void* data;
    void* allocBase;
    ushort len;
}

private struct FrameRec
{
    ubyte tag; /// first payload byte, 0 when the frame has no payload
    uint seq;
    ubyte flags;
}

private struct MockDev
{
    bool started;
    bool busy;
    size_t allocs;
    size_t frees;
    size_t accepted;
    FrameRec[128] wire;

    size_t live() const @safe @nogc nothrow
    {
        return allocs - frees;
    }

    size_t tagCount(ubyte tag) const @safe @nogc nothrow
    {
        size_t n;
        size_t seen = accepted < wire.length ? accepted : wire.length;
        foreach (i; 0 .. seen)
            if (wire[i].tag == tag)
                n += 1;
        return n;
    }
}

private __gshared MockDev dev;
private __gshared NetdevShim shim;
private __gshared SocketShard* activeShard;

/// Pulls (first payload byte, seq, flags) out of an IPv4/TCP frame.
/// Non-TCP frames report tag 0.
private FrameRec parseFrame(const(ubyte)[] f) @trusted @nogc nothrow pure
{
    FrameRec r;
    if (f.length < ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN)
        return r;
    if (f[12 .. 14] != [0x08, 0x00])
        return r;
    immutable size_t l3 = ETH_HLEN;
    immutable size_t ihl = cast(size_t)(f[l3] & 0xF) * 4;
    if (f[l3 + 9] != IPPROTO_TCP || l3 + ihl + TCP_HLEN_MIN > f.length)
        return r;
    immutable size_t l4 = l3 + ihl;
    immutable size_t thlen = cast(size_t)(f[l4 + 12] >> 4) * 4;
    if (l4 + thlen > f.length)
        return r;
    r.seq = (cast(uint) f[l4 + 4] << 24) | (cast(uint) f[l4 + 5] << 16) | (
            cast(uint) f[l4 + 6] << 8) | f[l4 + 7];
    r.flags = f[l4 + 13];
    immutable size_t pay = l4 + thlen;
    if (pay < f.length)
        r.tag = f[pay];
    return r;
}

static int mInfoGet(void* d, UkNetdevInfo* info) @system @nogc nothrow
{
    cast(void) d;
    info.maxRxQueues = 1;
    info.maxTxQueues = 1;
    info.maxMtu = 1500;
    info.ioAlign = 8;
    info.features = 0;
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
    if (m.busy)
        return cast(int) NetdevStatus.errBusy; // delayed completion: ring full
    auto b = cast(MockBuf*) pkt;
    const(ubyte)[] frame = (cast(ubyte*) b.data)[0 .. b.len];
    if (m.accepted < m.wire.length)
        m.wire[m.accepted] = parseFrame(frame);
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
/// stages the frame, exactly like glueFlush in the samples.
private int glueSink(const(ubyte)* data, size_t len) @trusted @nogc nothrow
{
    immutable bool seed = activeShard !is null && activeShard.table.takeTxChecksumSeed();
    return shim.stageAndKick(data[0 .. len], seed) ? 1 : 0;
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

private SocketShard* bringUp() @trusted
{
    dev = MockDev.init;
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
    assert((*sh).init(0, 1, cfg));
    sh.stack.arp.update(PEER_IP, PEER_MAC, 1);
    activeShard = sh;
    assert(sh.registerWithBridge(&glueSink));
    return sh;
}

/// Builds one Ethernet/IPv4/TCP test frame with correct checksums.
private size_t makeTcpFrame(const ref ubyte[6] dstMac, const ref ubyte[6] srcMac,
        const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, ushort srcPort,
        ushort dstPort, uint seq, uint ack, ubyte flags, ushort window,
        const(ubyte)[] payload, ubyte[] frame)
{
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
/// manual peer: the socket reaches ESTABLISHED without a listener.
/// Reports the iss.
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
    // With the sink wired, the SYN,ACK reply is delivered through the
    // sink; ingest reports an empty buffer.
    sh.table.ingest(frame[0 .. flen], t0 + 1, reply[]);
    TcpState st;
    assert(sh.table.stateOf(fd, st) && st == TcpState.ESTABLISHED);
}

private int tcpSocket() @trusted
{
    immutable int fd = bridgeCreate(1); // SOCK_STREAM
    assert(fd >= 0);
    assert(bridgeBind(fd, GUEST_IP.ptr, 0) == 0);
    return fd;
}

private void sendTagged(int fd, ubyte tag, ulong nowMs) @trusted
{
    ubyte[16] payload;
    payload[] = tag;
    assert(bridgeSendTo(fd, PEER_IP.ptr, PEER_PORT, payload.ptr,
            payload.length, nowMs) == payload.length);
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

@(
        "tx flush recovery: a busy sink defers the commit and the busy clock re-drives the bytes, once, in order")
@trusted unittest
{
    auto sh = bringUp();
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fdA = tcpSocket();
    immutable int fdB = tcpSocket();
    uint issA, issB;
    connectEstablish(sh, fdA, 10, 65535, issA);
    connectEstablish(sh, fdB, 12, 65535, issB);
    assert(shim.txPending() == 0);
    assert(dev.live() == 0);

    // Saturate: the driver answers -EBUSY (delayed TX completion) and
    // the shim staging ring is filled to capacity from outside.
    dev.busy = true;
    ubyte[64] filler;
    filler[] = 0x55;
    foreach (i; 0 .. DEFAULT_RING_CAPACITY)
        assert(shim.stageTx(filler[]));

    // Response A: the sink refuses staging. The frame is held, so it
    // is committed: the hold slot owns it and will deliver it.
    sendTagged(fdA, 0xA1, 20);
    assert(hasPosixTxHold(0));
    assert(seqView(sh, fdA).nxt == issA + 1 + 16);

    // Response B while the hold slot is busy: pre-fix the bridge
    // dropped this frame after advancing snd_nxt, stranding it until
    // the minimum RTO. Post-fix the flush defers: snd_nxt stands
    // still and nothing carries B on the wire, so the flush set and
    // the sequence space agree.
    sendTagged(fdB, 0xB2, 21);
    assert(hasPosixTxHold(0)); // still frame A
    assert(seqView(sh, fdB).nxt == issB + 1); // the B response is NOT committed

    // The driver drains. The held A goes out first, in wire order.
    dev.busy = false;
    assert(shim.flushAllTx() == DEFAULT_RING_CAPACITY);
    assert(flushPosixTxHold(0));
    assert(!hasPosixTxHold(0));
    assert(dev.tagCount(0xA1) == 1);
    assert(dev.tagCount(0xB2) == 0);

    // The busy-retry clock re-drives B within clock ticks. Pre-fix B
    // waited for the minimum RTO (>= 1 s), so this loop never saw it.
    bool bOut = false;
    foreach (step; 1 .. 16)
    {
        ubyte[1514] reply;
        size_t flen;
        while (sh.table.tickTimers(21 + step, reply[], flen) > 0)
        {
        }
        if (dev.tagCount(0xB2) == 1)
        {
            bOut = true;
            break;
        }
    }
    assert(bOut); // B re-driven at +N ms, not at +1000 ms

    // Exactly-once, and the commit now matches the wire.
    assert(dev.tagCount(0xB2) == 1);
    assert(dev.tagCount(0xA1) == 1);
    assert(seqView(sh, fdB).nxt == issB + 1 + 16);
    assert(!shim.hasIoError());
    assert(dev.live() == 0);
}

@("tx flush recovery: the held frame goes out exactly once when the hold drains")
@trusted unittest
{
    auto sh = bringUp();
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fd = tcpSocket();
    uint iss;
    connectEstablish(sh, fd, 10, 65535, iss);

    dev.busy = true;
    ubyte[64] filler;
    filler[] = 0x55;
    foreach (i; 0 .. DEFAULT_RING_CAPACITY)
        assert(shim.stageTx(filler[]));
    sendTagged(fd, 0xA1, 20);
    assert(hasPosixTxHold(0));

    // Two drain attempts while still busy must not duplicate the
    // held frame; each refusal keeps the single hold copy.
    assert(shim.flushAllTx() == 0);
    assert(!flushPosixTxHold(0));
    assert(hasPosixTxHold(0));
    assert(dev.tagCount(0xA1) == 0);

    dev.busy = false;
    assert(shim.flushAllTx() == DEFAULT_RING_CAPACITY);
    assert(flushPosixTxHold(0));
    assert(!hasPosixTxHold(0));
    assert(dev.tagCount(0xA1) == 1);
    assert(dev.live() == 0);
}
