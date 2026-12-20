// Bridge frame-sink contract regressions for ticket 8d296d1753.
//
// The EC2 ENA lens showed a 1.00 s quantum in the p99 tail at c64 and
// c256 once the burst RX/TX path tripled the frame rate. Root cause:
// the sample sinks (glueFlush in samples/nginx*, spring-boot, and
// tests/unikraft/guest.d) returned 0 when the frame was staged but the
// driver ring refused the flush. The bridge read 0 as "frame refused"
// and held a copy of a frame the TX ring already owned. The copy went
// out a second time, and while the hold stayed busy pushShard dropped
// every newer frame. A dropped single-segment response waits for the
// 1 s minimum RTO (TCPTV_MIN), which is the quantum on the lens.
//
// These tests drive a real SocketShard through the POSIX bridge into a
// real NetdevShim on a mock device whose driver ring answers -EAGAIN
// on demand. They pin two facts:
//   1. the legacy "staged and flushed" sink duplicates and drops,
//   2. NetdevShim.stageAndKick delivers each frame once, in order.
module netkraft.tx_sink_contract;

import core.stdc.stdlib : free, malloc;
import core.stdc.string : memcpy;

import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.net.wire.headers : ETH_HLEN, IPV4_HLEN_MIN, UDP_HLEN;
import netkraft.plat.unikraft.alloc : UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : NetdevShim, NetdevStatus, UK_NETDEV_F_PARTIAL_CSUM,
    UK_NETDEV_STATUS_SUCCESS, UkHwAddr, UkNetbuf, UkNetdevConf, UkNetdevInfo, UkNetdevOps;
import netkraft.plat.unikraft.ring : DEFAULT_RING_CAPACITY;
import netkraft.posix.shard : SocketShard;
import netkraft.posix.socket : bridgeBind, bridgeCreate, bridgeSendTo,
    flushPosixTxHold, hasPosixTxHold, resetPosixBridge;

@safe @nogc nothrow:

private enum ushort UDP_PORT = 9;
private enum ushort PEER_PORT = 7007;
private enum size_t UDP_PAYLOAD_OFF = ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN;
private immutable ubyte[4] GUEST_IP = [10, 0, 2, 15];
private immutable ubyte[4] PEER_IP = [10, 0, 2, 2];
private immutable ubyte[4] NETMASK = [255, 255, 255, 0];
private immutable ubyte[6] GUEST_MAC = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
private immutable ubyte[6] PEER_MAC = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];

// ---------------------------------------------------------------------------
// Mock device: records every frame the driver accepts, answers busyRc
// while `ringFull` is set.
// ---------------------------------------------------------------------------

private struct SinkBuf
{
    void* data;
    void* allocBase;
    ushort len;
    bool partialCsum;
}

private struct SinkDev
{
    UkHwAddr mac;
    bool started;
    bool ringFull;
    bool offloadEnabled;
    int busyRc = cast(int) NetdevStatus.errAgain;
    size_t allocs;
    size_t frees;
    size_t accepted;
    size_t kicks; /// accepted batch doorbells (deferred-notify driver)
    size_t kickTries; /// every txKickFn call, working or not
    bool kickSupported; /// false models a core without the kick patch
    ubyte[128] firstPayloadByte; /// payload tag of each accepted UDP frame
    bool[128] partialCsumSeen; /// whether each accepted frame carried partial checksum

    size_t live() const @safe @nogc nothrow
    {
        return allocs - frees;
    }
}

private __gshared SinkDev dev;
private __gshared NetdevShim shim;
private __gshared SocketShard* activeShard;

static int sInfoGet(void* d, UkNetdevInfo* info) @system @nogc nothrow
{
    auto m = cast(SinkDev*) d;
    info.maxRxQueues = 1;
    info.maxTxQueues = 1;
    info.maxMtu = 1500;
    info.ioAlign = 8;
    info.features = m.offloadEnabled ? UK_NETDEV_F_PARTIAL_CSUM : 0;
    return 0;
}

static int sConfigure(void* d, const(UkNetdevConf)* conf) @system @nogc nothrow
{
    cast(void) d;
    cast(void) conf;
    return 0;
}

static int sQueueConf(void* d, ushort qid, ushort nbDesc, void* allocator) @system @nogc nothrow
{
    cast(void) d;
    cast(void) qid;
    cast(void) nbDesc;
    cast(void) allocator;
    return 0;
}

static int sStart(void* d) @system @nogc nothrow
{
    (cast(SinkDev*) d).started = true;
    return 0;
}

static int sHwaddrGet(void* d, UkHwAddr* address) @system @nogc nothrow
{
    *address = (cast(SinkDev*) d).mac;
    return 1;
}

static ushort sMtuGet(void* d) @system @nogc nothrow
{
    cast(void) d;
    return 1500;
}

static UkNetbuf* sAllocNetbuf(void* d, void* allocator, size_t len,
        ushort headroom, ushort alignment) @system @nogc nothrow
{
    cast(void) allocator;
    cast(void) alignment;
    auto m = cast(SinkDev*) d;
    auto nb = cast(SinkBuf*) malloc(SinkBuf.sizeof);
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
    nb.partialCsum = false;
    return cast(UkNetbuf*) nb;
}

static void* sNetbufData(UkNetbuf* pkt) @system @nogc nothrow
{
    return (cast(SinkBuf*) pkt).data;
}

static ushort sNetbufLength(UkNetbuf* pkt) @system @nogc nothrow
{
    return (cast(SinkBuf*) pkt).len;
}

static void sSetNetbufLength(UkNetbuf* pkt, ushort len) @system @nogc nothrow
{
    (cast(SinkBuf*) pkt).len = len;
}

static ubyte sNetbufFlags(UkNetbuf* pkt) @system @nogc nothrow
{
    cast(void) pkt;
    return 0;
}

static void sSetPartialCsum(UkNetbuf* pkt, ushort csumStart, ushort csumOffset) @system @nogc nothrow
{
    cast(void) csumStart;
    cast(void) csumOffset;
    (cast(SinkBuf*) pkt).partialCsum = true;
}

static void sFreeNetbuf(void* d, UkNetbuf* pkt) @system @nogc nothrow
{
    auto m = cast(SinkDev*) d;
    if (pkt is null)
        return;
    m.frees += 1;
    free((cast(SinkBuf*) pkt).allocBase);
    free(cast(SinkBuf*) pkt);
}

static int sRxOne(void* d, ushort qid, UkNetbuf** pkt) @system @nogc nothrow
{
    cast(void) d;
    cast(void) qid;
    *pkt = null;
    return 0;
}

static int sTxOne(void* d, ushort qid, UkNetbuf* pkt) @system @nogc nothrow
{
    cast(void) qid;
    auto m = cast(SinkDev*) d;
    if (pkt is null || !m.started)
        return cast(int) NetdevStatus.errInvalid;
    if (m.ringFull)
        return m.busyRc; // driver ring full: retry later
    auto b = cast(SinkBuf*) pkt;
    if (m.accepted < m.firstPayloadByte.length)
    {
        m.firstPayloadByte[m.accepted] = b.len > UDP_PAYLOAD_OFF
            ? (cast(ubyte*) b.data)[UDP_PAYLOAD_OFF] : 0;
        m.partialCsumSeen[m.accepted] = b.partialCsum;
    }
    m.accepted += 1;
    sFreeNetbuf(d, pkt);
    return UK_NETDEV_STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// TX doorbell contract [Ticket 9708d7c1cd]: a deferred-notify driver
// (kickSupported) gets exactly one virtqueue_host_notify per submitted
// batch, one batch window costs one doorbell for all its frames, and a
// core without the deferred-kick patch (kickSupported false, the weak
// symbol null in production) is probed once and never called again.
// ---------------------------------------------------------------------------

static int sTxKick(void* d) @system @nogc nothrow
{
    auto m = cast(SinkDev*) d;
    m.kickTries += 1;
    if (!m.kickSupported)
        return -38; // -ENOSYS: no deferred doorbell on this driver
    m.kicks += 1;
    return 0;
}

private UkNetdevOps sinkOps() @trusted
{
    UkNetdevOps ops;
    ops.devHandle = &dev;
    ops.infoGetFn = &sInfoGet;
    ops.configureFn = &sConfigure;
    ops.rxqConfigureFn = &sQueueConf;
    ops.txqConfigureFn = &sQueueConf;
    ops.startFn = &sStart;
    ops.hwaddrGetFn = &sHwaddrGet;
    ops.mtuGetFn = &sMtuGet;
    ops.rxOneFn = &sRxOne;
    ops.txOneFn = &sTxOne;
    ops.txKickFn = &sTxKick;
    ops.allocNetbufFn = &sAllocNetbuf;
    ops.netbufDataFn = &sNetbufData;
    ops.netbufLengthFn = &sNetbufLength;
    ops.netbufSetLengthFn = &sSetNetbufLength;
    ops.netbufFlagsFn = &sNetbufFlags;
    ops.netbufSetPartialCsumFn = &sSetPartialCsum;
    ops.freeNetbufFn = &sFreeNetbuf;
    return ops;
}

// ---------------------------------------------------------------------------
// The two sink shapes under test
// ---------------------------------------------------------------------------

/// The pre-fix sample sink: 1 only when the frame was staged AND the
/// flush moved at least one frame to the driver.
private int legacySink(const(ubyte)* data, size_t len) @trusted @nogc nothrow
{
    return shim.stageTxBatched(data[0 .. len]) && shim.flushAllTx() >= 1 ? 1 : 0;
}

/// The fixed sample sink.
private int fixedSink(const(ubyte)* data, size_t len) @trusted @nogc nothrow
{
    return shim.stageAndKick(data[0 .. len]) ? 1 : 0;
}

/// Production-shape sink that consumes txChecksumSeed on each call.
private int offloadSink(const(ubyte)* data, size_t len) @trusted @nogc nothrow
{
    immutable bool seed = activeShard !is null && activeShard.table.takeTxChecksumSeed();
    return shim.stageAndKick(data[0 .. len], seed) ? 1 : 0;
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

private SocketShard* bringUp(int function(const(ubyte)*,
        size_t) @trusted @nogc nothrow sink, bool offload = false) @trusted
{
    dev = SinkDev.init;
    dev.offloadEnabled = offload;
    shim = NetdevShim.create(sinkOps(), UkAllocator.createDefault(),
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
    cfg.txChecksumOffload = offload;
    assert((*sh).init(0, 1, cfg));
    sh.stack.arp.update(PEER_IP, PEER_MAC, 1);
    activeShard = sh;
    assert(sh.registerWithBridge(sink));
    return sh;
}

private int udpSocket() @trusted
{
    immutable int fd = bridgeCreate(2); // SOCK_DGRAM
    assert(fd >= 0);
    assert(bridgeBind(fd, GUEST_IP.ptr, UDP_PORT) == 0);
    return fd;
}

private void sendTagged(int fd, ubyte tag, ulong nowMs) @trusted
{
    ubyte[16] payload;
    payload[] = tag;
    assert(bridgeSendTo(fd, PEER_IP.ptr, PEER_PORT, payload.ptr,
            payload.length, nowMs) == payload.length);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

@("tx sink: the legacy staged-and-flushed sink duplicates a staged frame and drops the next one")
@trusted unittest
{
    auto sh = bringUp(&legacySink);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fd = udpSocket();

    // Driver ring full: frame A is staged, but the flush moves nothing.
    // The legacy sink reports 0, so the bridge also holds a copy of A.
    dev.ringFull = true;
    sendTagged(fd, 0xA1, 10);
    assert(shim.txPending() == 1);

    // Still full: the hold retry stages A a second time and fails again,
    // so frame B never reaches the sink.
    sendTagged(fd, 0xB2, 11);
    assert(shim.txPending() == 2);

    // The driver drains. The wire sees A twice and never sees B.
    dev.ringFull = false;
    assert(shim.flushAllTx() == 2);
    assert(dev.accepted == 2);
    assert(dev.firstPayloadByte[0] == 0xA1);
    assert(dev.firstPayloadByte[1] == 0xA1);
    assert(dev.live() == 0);
}

@("tx sink: stageAndKick keeps a refused flush staged and delivers every frame once, in order")
@trusted unittest
{
    auto sh = bringUp(&fixedSink);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fd = udpSocket();

    dev.ringFull = true;
    sendTagged(fd, 0xA1, 10);
    sendTagged(fd, 0xB2, 11);
    sendTagged(fd, 0xC3, 12);
    assert(shim.txPending() == 3); // each frame staged once, none held

    // The driver drains. The next sink call also flushes the backlog.
    dev.ringFull = false;
    sendTagged(fd, 0xD4, 13);
    assert(shim.txPending() == 0);
    assert(dev.accepted == 4);
    assert(dev.firstPayloadByte[0 .. 4] == [0xA1, 0xB2, 0xC3, 0xD4]);
    assert(dev.live() == 0);
}

@("tx sink: stageAndKick sends at once when the driver ring has room")
@trusted unittest
{
    auto sh = bringUp(&fixedSink);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fd = udpSocket();

    sendTagged(fd, 0x11, 10);
    assert(shim.txPending() == 0);
    assert(dev.accepted == 1);
    assert(dev.firstPayloadByte[0] == 0x11);
    assert(dev.live() == 0);
}

@("tx sink: stageAndKick keeps -EBUSY frames staged without ioError or bridge hold")
@trusted unittest
{
    auto sh = bringUp(&fixedSink);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fd = udpSocket();

    dev.busyRc = cast(int) NetdevStatus.errBusy;
    dev.ringFull = true;
    sendTagged(fd, 0xA1, 10);
    sendTagged(fd, 0xB2, 11);
    sendTagged(fd, 0xC3, 12);
    assert(shim.txPending() == 3);
    assert(!shim.hasIoError());
    assert(!hasPosixTxHold(0));

    dev.ringFull = false;
    sendTagged(fd, 0xD4, 13);
    assert(shim.txPending() == 0);
    assert(!shim.hasIoError());
    assert(dev.accepted == 4);
    assert(dev.firstPayloadByte[0 .. 4] == [0xA1, 0xB2, 0xC3, 0xD4]);
    assert(dev.live() == 0);
}

@("tx sink: shardTxHold preserves offload seed across flushPosixTxHold and next send")
@trusted unittest
{
    auto sh = bringUp(&offloadSink, true);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fd = udpSocket();
    ubyte[16] filler;
    filler[] = 0x55;

    // Subcase A: overflow txRing under -EBUSY, drain ring, then drain hold via flushPosixTxHold.
    dev.busyRc = cast(int) NetdevStatus.errBusy;
    dev.ringFull = true;
    foreach (i; 0 .. DEFAULT_RING_CAPACITY)
        assert(shim.stageTx(filler[]));
    sendTagged(fd, 0xA1, 10);
    assert(hasPosixTxHold(0));
    assert(!shim.hasIoError());

    dev.ringFull = false;
    assert(shim.flushAllTx() == DEFAULT_RING_CAPACITY);
    assert(flushPosixTxHold(0));
    assert(!hasPosixTxHold(0));
    assert(dev.accepted == DEFAULT_RING_CAPACITY + 1);
    assert(dev.firstPayloadByte[DEFAULT_RING_CAPACITY] == 0xA1);
    assert(dev.partialCsumSeen[DEFAULT_RING_CAPACITY]);
    assert(dev.live() == 0);

    // Subcase B: overflow txRing again, drain ring, then send 0xB2 via bridgeSendTo.
    // The held 0xA1 must keep its seed and must not steal 0xB2's seed.
    dev.accepted = 0;
    dev.ringFull = true;
    foreach (i; 0 .. DEFAULT_RING_CAPACITY)
        assert(shim.stageTx(filler[]));
    sendTagged(fd, 0xA1, 20);
    assert(hasPosixTxHold(0));

    dev.ringFull = false;
    assert(shim.flushAllTx() == DEFAULT_RING_CAPACITY);
    sendTagged(fd, 0xB2, 21);
    assert(!hasPosixTxHold(0));
    assert(dev.accepted == DEFAULT_RING_CAPACITY + 2);
    assert(dev.firstPayloadByte[DEFAULT_RING_CAPACITY] == 0xA1);
    assert(dev.partialCsumSeen[DEFAULT_RING_CAPACITY]);
    assert(dev.firstPayloadByte[DEFAULT_RING_CAPACITY + 1] == 0xB2);
    assert(dev.partialCsumSeen[DEFAULT_RING_CAPACITY + 1]);
    assert(!shim.hasIoError());
    assert(dev.live() == 0);
}

@("tx kick: one doorbell per submitted batch; none on a driver without the deferred-kick patch")
@trusted unittest
{
    auto sh = bringUp(&fixedSink);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fd = udpSocket();

    // Deferred-notify driver (the kick patch is applied): each flush
    // that submits frames rings the doorbell exactly once.
    dev.kickSupported = true;
    sendTagged(fd, 0xA1, 10);
    sendTagged(fd, 0xB2, 11);
    sendTagged(fd, 0xC3, 12);
    assert(dev.accepted == 3);
    assert(dev.kicks == 3); // no window: one single-frame flush per send

    // Core without the patch (weak symbol null): the shim probes the
    // kick once, sees the failure answer, and stops calling it. The
    // driver notifies per frame inside txOneFn, so correctness stands.
    auto sh2 = bringUp(&fixedSink);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh2);
    }
    immutable int fd2 = udpSocket();
    sendTagged(fd2, 0xA1, 10);
    sendTagged(fd2, 0xB2, 11);
    assert(dev.accepted == 2);
    assert(dev.kicks == 0);
    assert(dev.kickTries == 1); // probed once on the first batch, then remembered
}

@("tx kick: one batch window stages without notifying and closes with one flush and one doorbell")
@trusted unittest
{
    auto sh = bringUp(&fixedSink);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fd = udpSocket();
    dev.kickSupported = true;

    // The posix ABI brackets one inline op like this: the sink accepts
    // every frame (commit-after-accept holds), nothing reaches the
    // driver, and the doorbell stays silent until the window closes.
    shim.beginTxBatch();
    sendTagged(fd, 0xA1, 10);
    sendTagged(fd, 0xB2, 11);
    sendTagged(fd, 0xC3, 12);
    assert(shim.txPending() == 3);
    assert(dev.accepted == 0);
    assert(dev.kicks == 0);
    assert(!hasPosixTxHold(0)); // each frame was accepted at staging
    assert(shim.endTxBatch());
    assert(shim.txPending() == 0);
    assert(dev.accepted == 3);
    assert(dev.firstPayloadByte[0 .. 3] == [0xA1, 0xB2, 0xC3]); // FIFO kept
    assert(dev.kicks == 1); // the whole window cost one doorbell
    assert(dev.live() == 0);
}

@("tx kick: windows nest; every close sends what the ring holds, once and in order")
@trusted unittest
{
    auto sh = bringUp(&fixedSink);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fd = udpSocket();
    dev.kickSupported = true;

    shim.beginTxBatch();
    sendTagged(fd, 0xA1, 10);
    shim.beginTxBatch(); // a nested bracket (a blocked op overlapping a peer's)
    sendTagged(fd, 0xB2, 11);
    // A close sends the ring unconditionally: frames A1 and B2 were
    // already accepted by the table, so sending them at the inner
    // close is early, never lost, and keeps FIFO order.
    assert(shim.endTxBatch());
    assert(dev.accepted == 2);
    assert(dev.firstPayloadByte[0 .. 2] == [0xA1, 0xB2]);
    assert(dev.kicks == 1);
    assert(!shim.endTxBatch()); // outer close: nothing left to send
    assert(dev.kicks == 1);
    assert(dev.live() == 0);
}

@("tx kick: a refused end-of-batch flush keeps frames staged and retries with one doorbell")
@trusted unittest
{
    auto sh = bringUp(&fixedSink);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fd = udpSocket();
    dev.kickSupported = true;

    shim.beginTxBatch();
    sendTagged(fd, 0xA1, 10);
    sendTagged(fd, 0xB2, 11);
    dev.ringFull = true; // the driver refuses the whole closing batch
    assert(!shim.endTxBatch());
    assert(shim.txPending() == 2); // frames stay in the ring, once each
    assert(dev.accepted == 0);
    assert(dev.kicks == 0); // nothing submitted: no doorbell

    dev.ringFull = false;
    assert(shim.flushAllTx() == 2);
    assert(dev.accepted == 2);
    assert(dev.firstPayloadByte[0 .. 2] == [0xA1, 0xB2]);
    assert(dev.kicks == 1);
    assert(dev.live() == 0);
}

@("tx kick: a full staging ring inside a window flushes under pressure and keeps order")
@trusted unittest
{
    auto sh = bringUp(&fixedSink);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    immutable int fd = udpSocket();
    dev.kickSupported = true;

    // The window defers flushes, but a staging ring that fills forces
    // one: stageTxBatched drains the backlog before pushing, so no
    // frame is ever dropped and the doorbell rings per real batch.
    shim.beginTxBatch();
    foreach (i; 0 .. DEFAULT_RING_CAPACITY + 2)
        sendTagged(fd, cast(ubyte)(0x10 + i % 0xEF), 10 + i);
    assert(dev.accepted == DEFAULT_RING_CAPACITY); // the forced batch already left
    assert(dev.kicks == 1);
    assert(shim.txPending() == 2);
    assert(shim.endTxBatch());
    assert(dev.accepted == DEFAULT_RING_CAPACITY + 2);
    assert(dev.kicks == 2); // forced batch + closing batch
    bool ordered = true;
    foreach (i; 0 .. DEFAULT_RING_CAPACITY + 2)
        ordered &= dev.firstPayloadByte[i] == cast(ubyte)(0x10 + i % 0xEF);
    assert(ordered);
    assert(dev.live() == 0);
}

@("tx kick: txImmediate rings the doorbell for its single frame")
@trusted unittest
{
    auto sh = bringUp(&fixedSink);
    scope (exit)
    {
        resetPosixBridge();
        activeShard = null;
        free(sh);
    }
    dev.kickSupported = true;

    // Control frames bypass the staging ring; on a deferred-notify
    // driver they must ring their own doorbell or sit unseen.
    ubyte[64] frame;
    frame[] = 0x33;
    assert(shim.txImmediate(frame[]));
    assert(dev.accepted == 1);
    assert(dev.kicks == 1);
    assert(dev.live() == 0);
}
