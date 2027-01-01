// Netdev audit regressions for ticket 0ebbf564fa.
// Covers hard TX driver errors, staged netbuf release on rebind and
// teardown, the pollRxDirect ring clamp, and the batch-pop pollRx guard.
// The mock device follows the CsumMockDev pattern from
// tests/netkraft/csum_offload.d and adds allocation counters plus
// scriptable TX driver statuses.
module netkraft.netdev_audit;

import core.stdc.stdlib : free, malloc;

import netkraft.plat.unikraft.alloc : UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : DEFAULT_RX_BURST, NetdevQueueT,
    NetdevShim, NetdevStatus, UK_NETDEV_STATUS_MORE, UK_NETDEV_STATUS_SUCCESS,
    UkHwAddr, UkNetbuf, UkNetdevConf, UkNetdevInfo, UkNetdevOps, UkRxEnd, UkRxSlot;
import netkraft.plat.unikraft.ring : PacketRing, RxTier;

@safe @nogc nothrow:

// ---------------------------------------------------------------------------
// Mock device with live-buffer counters and scriptable TX statuses
// ---------------------------------------------------------------------------

private struct AuditBuf
{
    void* data;
    void* allocBase;
    ushort len;
}

/// Loopback device that delivers scripted RX frames and answers TX with
/// a scripted status. allocs minus frees is the number of driver buffers
/// the stack still holds, so a leaked netbuf shows up as a non-zero
/// live() count.
private struct AuditDev
{
    UkHwAddr mac;
    uint features;
    bool started;
    size_t allocs;
    size_t frees;
    size_t txCalls;
    int lastMax; /// last burst count the queue asked for
    int lastCap; /// last slot-array capacity the queue passed
    int failRc; /// status to answer TX with; 0 means accept
    size_t failLeft; /// how many TX calls answer with failRc
    PacketRing!16 wire; /// frames the device will deliver on RX

    size_t live() const @safe @nogc nothrow
    {
        return allocs - frees;
    }

    void queueRx(const(ubyte)[] frame) @trusted @nogc nothrow
    {
        assert(wire.push(frame, 0, 0));
    }
}

static int aInfoGet(void* dev, UkNetdevInfo* info) @system @nogc nothrow
{
    auto m = cast(AuditDev*) dev;
    info.maxRxQueues = 1;
    info.maxTxQueues = 1;
    info.maxMtu = 1500;
    info.ioAlign = 8;
    info.features = m.features;
    return 0;
}

static int aConfigure(void* dev, const(UkNetdevConf)* conf) @system @nogc nothrow
{
    cast(void) dev;
    cast(void) conf;
    return 0;
}

static int aQueueConf(void* dev, ushort qid, ushort nbDesc, void* allocator) @system @nogc nothrow
{
    cast(void) dev;
    cast(void) qid;
    cast(void) nbDesc;
    cast(void) allocator;
    return 0;
}

static int aStart(void* dev) @system @nogc nothrow
{
    (cast(AuditDev*) dev).started = true;
    return 0;
}

static int aHwaddrGet(void* dev, UkHwAddr* address) @system @nogc nothrow
{
    *address = (cast(AuditDev*) dev).mac;
    return 1;
}

static ushort aMtuGet(void* dev) @system @nogc nothrow
{
    cast(void) dev;
    return 1500;
}

static UkNetbuf* aAllocNetbuf(void* dev, void* allocator, size_t len,
        ushort headroom, ushort alignment) @system @nogc nothrow
{
    cast(void) allocator;
    cast(void) alignment;
    auto m = cast(AuditDev*) dev;
    m.allocs += 1;
    auto nb = cast(AuditBuf*) malloc(AuditBuf.sizeof);
    if (nb is null)
        return null;
    void* raw = malloc(len + headroom + 1);
    if (raw is null)
    {
        free(nb);
        return null;
    }
    nb.data = (cast(ubyte*) raw) + headroom;
    nb.allocBase = raw;
    nb.len = 0;
    return cast(UkNetbuf*) nb;
}

static void* aNetbufData(UkNetbuf* pkt) @system @nogc nothrow
{
    return (cast(AuditBuf*) pkt).data;
}

static ushort aNetbufLength(UkNetbuf* pkt) @system @nogc nothrow
{
    return (cast(AuditBuf*) pkt).len;
}

static void aSetNetbufLength(UkNetbuf* pkt, ushort len) @system @nogc nothrow
{
    (cast(AuditBuf*) pkt).len = len;
}

static ubyte aNetbufFlags(UkNetbuf* pkt) @system @nogc nothrow
{
    cast(void) pkt;
    return 0;
}

static void aFreeNetbuf(void* dev, UkNetbuf* pkt) @system @nogc nothrow
{
    auto m = cast(AuditDev*) dev;
    if (pkt !is null)
    {
        m.frees += 1;
        free((cast(AuditBuf*) pkt).allocBase);
        free(cast(AuditBuf*) pkt);
    }
}

static int aRxOne(void* dev, ushort qid, UkNetbuf** pkt) @system @nogc nothrow
{
    cast(void) qid;
    auto m = cast(AuditDev*) dev;
    *pkt = null;
    if (!m.started || m.wire.empty())
        return 0;
    size_t idx;
    if (!m.wire.acquireRead(idx))
        return 0;
    const view = m.wire.constSlotAt(idx).constSlice();
    UkNetbuf* nb = aAllocNetbuf(dev, null, view.length, 0, 0);
    if (nb is null)
        return cast(int) NetdevStatus.errNomem;
    (cast(ubyte*) aNetbufData(nb))[0 .. view.length] = view[];
    aSetNetbufLength(nb, cast(ushort) view.length);
    m.wire.releaseRead();
    *pkt = nb;
    // Report MORE while the wire still holds frames, like a device with
    // a full burst pending.
    return m.wire.empty() ? UK_NETDEV_STATUS_SUCCESS
        : (UK_NETDEV_STATUS_SUCCESS | UK_NETDEV_STATUS_MORE);
}

/// Mirrors the batch C shim netkraft_uk_netdev_rx_burst: one call
/// delivers the frame slots plus the stop status, and it stops at the
/// smaller of the requested count and the capacity it is given.
static int aRxBurst(void* dev, ushort qid, UkRxSlot* slots, int max, int cap, UkRxEnd* end) @system @nogc nothrow
{
    auto m = cast(AuditDev*) dev;
    m.lastMax = max;
    m.lastCap = cap;
    end.pkt = null;
    end.rc = 0;
    end.bad = 0;
    end.underrun = 0;
    int n = 0;
    // Shim contract: the caller never asks for more slots than the
    // capacity it names. Every burst call through these mocks is
    // checked here. [Ticket f20b7138d2]
    assert(max <= cap);
    assert(cap > 0);
    // Mirrors the C shim bound: stop at the smaller request. [Ticket
    // f20b7138d2]
    immutable int limit = max < cap ? max : cap;
    while (n < limit)
    {
        UkNetbuf* pkt = null;
        int rc = aRxOne(dev, qid, &pkt);
        if (rc < 0 || (rc & UK_NETDEV_STATUS_SUCCESS) == 0 || pkt is null)
        {
            end.pkt = pkt;
            end.rc = rc;
            end.bad = 1;
            return n;
        }
        slots[n].pkt = pkt;
        slots[n].data = aNetbufData(pkt);
        slots[n].len = aNetbufLength(pkt);
        slots[n].flags = 0;
        n += 1;
        if ((rc & UK_NETDEV_STATUS_MORE) == 0)
            return n;
    }
    return n;
}

/// Answers TX with the scripted status while the script lasts. A
/// scripted status means the driver did not take the buffer.
static int aTxOne(void* dev, ushort qid, UkNetbuf* pkt) @system @nogc nothrow
{
    cast(void) qid;
    auto m = cast(AuditDev*) dev;
    if (pkt is null)
        return cast(int) NetdevStatus.errInvalid;
    m.txCalls += 1;
    if (m.failLeft > 0)
    {
        m.failLeft -= 1;
        if (m.failRc != 0)
            return m.failRc;
    }
    if (!m.started)
        return cast(int) NetdevStatus.errInvalid;
    aFreeNetbuf(dev, pkt);
    return UK_NETDEV_STATUS_SUCCESS;
}

private struct AuditOpsFlags
{
    bool withBurst;
    bool withRxOne = true;
}

private UkNetdevOps mockOps(ref AuditDev dev, AuditOpsFlags flags = AuditOpsFlags.init) @trusted
{
    UkNetdevOps ops;
    () @trusted {
        ops.devHandle = &dev;
        ops.infoGetFn = &aInfoGet;
        ops.configureFn = &aConfigure;
        ops.rxqConfigureFn = &aQueueConf;
        ops.txqConfigureFn = &aQueueConf;
        ops.startFn = &aStart;
        ops.hwaddrGetFn = &aHwaddrGet;
        ops.mtuGetFn = &aMtuGet;
        ops.rxOneFn = flags.withRxOne ? &aRxOne : null;
        ops.txOneFn = &aTxOne;
        ops.rxBurstFn = flags.withBurst ? &aRxBurst : null;
        ops.allocNetbufFn = &aAllocNetbuf;
        ops.netbufDataFn = &aNetbufData;
        ops.netbufLengthFn = &aNetbufLength;
        ops.netbufSetLengthFn = &aSetNetbufLength;
        ops.netbufFlagsFn = &aNetbufFlags;
        ops.freeNetbufFn = &aFreeNetbuf;
    }();
    return ops;
}

/// Brings up one started shim plus a bound queue handle on queue 0.
private void bringUp(size_t RingCap)(ref AuditDev dev, ref NetdevShim shim,
        ref NetdevQueueT!RingCap outQueue, AuditOpsFlags flags = AuditOpsFlags.init) @trusted
{
    shim = NetdevShim.create(mockOps(dev, flags), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(16, 16, 1, 1));
    assert(shim.start());
    assert(shim.bindQueue(0, outQueue));
    assert(outQueue.isBound());
}

/// Fills dst with one test frame and returns its length.
private size_t fillFrame(ubyte tag, ubyte[] dst)
{
    foreach (i; 0 .. dst.length)
        dst[i] = cast(ubyte)(tag + i);
    return dst.length;
}

// ---------------------------------------------------------------------------
// Hard TX driver errors
// ---------------------------------------------------------------------------

@("TX hard error: flushTx pops and frees the rejected buffer, sets ioError, and keeps draining")
unittest
{
    AuditDev dev;
    NetdevShim shim;
    NetdevQueueT!8 q;
    bringUp(dev, shim, q);

    ubyte[16] frame;
    immutable size_t frameLen = fillFrame(0xA5, frame[]);

    // The first submit hits a hard driver error. The other two pass.
    dev.failRc = cast(int) NetdevStatus.errIo;
    dev.failLeft = 1;
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.txPending() == 3);
    assert(dev.live() == 3);
    assert(!q.hasIoError());

    // The rejected buffer leaves the queue and returns to the driver.
    // The flush does not stop there: the frames behind it go out.
    assert(q.flushTx(8) == 2);
    assert(q.txPending() == 0);
    assert(q.hasIoError());
    assert(dev.live() == 0);
    assert(dev.txCalls == 3);

    // The queue stays usable after the hard error.
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.flushTx(8) == 2);
    assert(q.txPending() == 0);
    assert(dev.live() == 0);
    assert(dev.txCalls == 5);
}

@("TX -EAGAIN stays retryable: the buffer stays queued and no ioError is set")
unittest
{
    AuditDev dev;
    NetdevShim shim;
    NetdevQueueT!8 q;
    bringUp(dev, shim, q);

    ubyte[16] frame;
    immutable size_t frameLen = fillFrame(0x3C, frame[]);

    dev.failRc = cast(int) NetdevStatus.errAgain;
    dev.failLeft = 1;
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.flushTx(8) == 0);
    assert(q.txPending() == 2);
    assert(dev.live() == 2);
    assert(!q.hasIoError());

    // The same buffers go out once the driver ring has room again.
    dev.failRc = 0;
    dev.failLeft = 0;
    assert(q.flushTx(8) == 2);
    assert(q.txPending() == 0);
    assert(dev.live() == 0);
}

@("TX -EBUSY stays retryable on queue and shim: buffers stay staged without ioError")
unittest
{
    AuditDev qdev;
    NetdevShim qshim;
    NetdevQueueT!8 q;
    bringUp(qdev, qshim, q);

    ubyte[16] frame;
    immutable size_t frameLen = fillFrame(0x4D, frame[]);

    qdev.failRc = cast(int) NetdevStatus.errBusy;
    qdev.failLeft = 1;
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.flushTx(8) == 0);
    assert(q.txPending() == 2);
    assert(qdev.live() == 2);
    assert(!q.hasIoError());

    qdev.failRc = 0;
    qdev.failLeft = 0;
    assert(q.flushTx(8) == 2);
    assert(q.txPending() == 0);
    assert(!q.hasIoError());
    assert(qdev.live() == 0);

    AuditDev sdev;
    auto shim = NetdevShim.create(mockOps(sdev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(16, 16, 1, 1));
    assert(shim.start());

    sdev.failRc = cast(int) NetdevStatus.errBusy;
    sdev.failLeft = 1;
    assert(shim.stageTx(frame[0 .. frameLen]));
    assert(shim.stageTx(frame[0 .. frameLen]));
    assert(shim.flushTx(8) == 0);
    assert(shim.txPending() == 2);
    assert(sdev.live() == 0);
    assert(!shim.hasIoError());

    sdev.failRc = 0;
    sdev.failLeft = 0;
    assert(shim.flushTx(8) == 2);
    assert(shim.txPending() == 0);
    assert(!shim.hasIoError());
    assert(sdev.live() == 0);
}

@("Shim TX hard error: the byte-ring flush drains past a rejected frame")
unittest
{
    AuditDev dev;
    auto shim = NetdevShim.create(mockOps(dev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(16, 16, 1, 1));
    assert(shim.start());

    ubyte[16] frame;
    immutable size_t frameLen = fillFrame(0x77, frame[]);

    dev.failRc = cast(int) NetdevStatus.errInvalid;
    dev.failLeft = 1;
    assert(shim.stageTx(frame[0 .. frameLen]));
    assert(shim.stageTx(frame[0 .. frameLen]));
    assert(shim.stageTx(frame[0 .. frameLen]));
    assert(shim.txPending() == 3);

    // The rejected ring slot is consumed, so the ring keeps moving.
    assert(shim.flushTx(16) == 2);
    assert(shim.txPending() == 0);
    assert(shim.hasIoError());
    assert(dev.live() == 0);
}

// ---------------------------------------------------------------------------
// Staged netbuf release on rebind and teardown
// ---------------------------------------------------------------------------

@("Rebind over a live queue handle frees the buffers it staged")
unittest
{
    AuditDev dev;
    NetdevShim shim;
    NetdevQueueT!8 q;
    bringUp(dev, shim, q);

    ubyte[16] frame;
    immutable size_t frameLen = fillFrame(0x91, frame[]);

    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.txPending() == 2);
    assert(dev.live() == 2);

    // Rebinding the same handle must not drop the staged buffers.
    assert(shim.bindQueue(0, q));
    assert(q.isBound());
    assert(q.txPending() == 0);
    assert(dev.live() == 0);
    assert(!q.hasIoError());

    // The rebound handle works.
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.flushTx(8) == 1);
    assert(dev.live() == 0);
}

@("Queue teardown frees every staged buffer and closes the handle")
unittest
{
    AuditDev dev;
    NetdevShim shim;
    NetdevQueueT!8 q;
    bringUp(dev, shim, q);

    ubyte[16] frame;
    immutable size_t frameLen = fillFrame(0xB4, frame[]);

    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.txPending() == 3);
    assert(dev.live() == 3);

    q.reset();
    assert(!q.isBound());
    assert(q.txPending() == 0);
    assert(q.rxPending() == 0);
    assert(dev.live() == 0);

    // An unbound handle refuses every path.
    assert(!q.stageTx(frame[0 .. frameLen]));
    assert(q.flushTx(8) == 0);
    assert(q.pollRx(8) == 0);
    assert(dev.live() == 0);

    // Binding again makes the handle usable.
    assert(shim.bindQueue(0, q));
    assert(q.isBound());
    assert(q.stageTx(frame[0 .. frameLen]));
    assert(q.flushTx(8) == 1);
    assert(dev.live() == 0);
}

// ---------------------------------------------------------------------------
// pollRxDirect ring clamp
// ---------------------------------------------------------------------------

private struct AuditSink
{
    ubyte[8][8] frames;
    size_t n;
    size_t pauseAt; /// 0: never pause
}

private bool auditSink(void* ctx, const(ubyte)[] frame, ulong tsNs, bool hwCsumValid) @trusted
{
    cast(void) tsNs;
    cast(void) hwCsumValid;
    auto r = cast(AuditSink*) ctx;
    assert(frame.length <= r.frames[0].length);
    r.frames[r.n][0 .. frame.length] = frame[];
    r.n += 1;
    return r.pauseAt == 0 || r.n != r.pauseAt;
}

@("pollRxDirect clamps its burst to the free slots of the normal tier")
unittest
{
    AuditDev dev;
    dev.mac.addrBytes = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    NetdevShim shim;
    NetdevQueueT!4 q;
    // The batch shim is present, so the burst path answers one call.
    bringUp(dev, shim, q, AuditOpsFlags(true));

    // Stage two frames first, so the tier has two free slots left.
    ubyte[8] pre;
    immutable size_t preLen = fillFrame(0x10, pre[]);
    dev.queueRx(pre[]);
    dev.queueRx(pre[]);
    assert(q.pollRx(4) == 2);
    assert(q.rxPendingTier(RxTier.normal) == 2);

    // Eight more frames wait on the device. The sink pauses on its
    // first frame, so the rest of the burst must stage in the ring.
    ubyte[8] scratch;
    ubyte[8] first;
    ubyte[8] staged;
    foreach (i; 0 .. 8)
    {
        immutable size_t len = fillFrame(cast(ubyte)(0x20 + i * 0x10), scratch[]);
        if (i == 0)
            first[] = scratch[];
        if (i == 1)
            staged[] = scratch[];
        dev.queueRx(scratch[0 .. len]);
    }

    AuditSink rec;
    rec.pauseAt = 1;
    assert(() @trusted { return q.pollRxDirect(&auditSink, &rec, 32); }() == 1);
    assert(rec.n == 1);
    assert(rec.frames[0][] == first[]);

    // Only the two free tier slots were pulled: one went to the sink,
    // one staged. Nothing overflowed the ring, so no sticky ioError.
    assert(!q.hasIoError());
    assert(q.rxPendingTier(RxTier.normal) == 3);
    assert(dev.wire.count() == 6);
    assert(dev.live() == 0);

    // The staged frames reach the caller in arrival order.
    ubyte[16] dst;
    size_t len;
    ulong ts;
    assert(q.recvPacket(dst[], len, ts) && len == preLen);
    assert(dst[0 .. preLen] == pre[]);
    assert(q.recvPacket(dst[], len, ts) && len == preLen);
    assert(dst[0 .. preLen] == pre[]);
    assert(q.recvPacket(dst[], len, ts) && len == staged.length);
    assert(dst[0 .. staged.length] == staged[]);
    assert(!q.recvPacket(dst[], len, ts));
    assert(!q.hasIoError());
    assert(dev.live() == 0);
}

// ---------------------------------------------------------------------------
// Burst capacity contract
// ---------------------------------------------------------------------------

// Ticket f20b7138d2: the batch RX shim takes the capacity of the caller
// slot array next to the count it asks for. The queue must name the
// array it really owns, so a shim that stops at the smaller bound can
// never write past that array across the C boundary.
@("poll paths hand the burst shim the capacity of its own slot array")
unittest
{
    AuditDev dev;
    NetdevShim shim;
    NetdevQueueT!4 q;
    bringUp(dev, shim, q, AuditOpsFlags(true));

    ubyte[8] frame;
    immutable size_t frameLen = fillFrame(0x50, frame[]);
    // More frames wait than one burst can carry, so the request is
    // smaller than the capacity the queue names. The mock wire holds
    // 16 frames.
    foreach (i; 0 .. 12)
        dev.queueRx(frame[]);

    AuditSink rec;
    assert(() @trusted { return q.pollRxDirect(&auditSink, &rec, 64); }() == 4);
    assert(dev.lastCap == cast(int) DEFAULT_RX_BURST);
    assert(dev.lastMax <= dev.lastCap);

    // The staged path follows the same contract.
    assert(q.pollRx(64) > 0);
    assert(dev.lastCap == cast(int) DEFAULT_RX_BURST);
    assert(dev.lastMax <= dev.lastCap);
    assert(!q.hasIoError());
    assert(dev.live() == 0);
    cast(void) frameLen;
}

// ---------------------------------------------------------------------------
// pollRx guard with a batch-only ops table
// ---------------------------------------------------------------------------

@("pollRx runs on the batch RX shim when no single-pop path is bound")
unittest
{
    AuditDev dev;
    NetdevShim shim;
    NetdevQueueT!8 q;
    // rxOneFn is null: only the batch shim, the equivalent of
    // netkraft_uk_netdev_rx_burst, exists. pollRx must still work.
    bringUp(dev, shim, q, AuditOpsFlags(true, false));

    ubyte[8] frame;
    immutable size_t frameLen = fillFrame(0x40, frame[]);
    dev.queueRx(frame[]);
    dev.queueRx(frame[]);
    dev.queueRx(frame[]);

    assert(q.pollRx(8) == 3);
    assert(q.rxPending() == 3);
    assert(!q.hasIoError());

    ubyte[16] dst;
    size_t len;
    ulong ts;
    foreach (i; 0 .. 3)
    {
        assert(q.recvPacket(dst[], len, ts));
        assert(len == frameLen && dst[0 .. frameLen] == frame[]);
    }
    assert(dev.live() == 0);
}
