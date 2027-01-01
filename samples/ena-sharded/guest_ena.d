/// Multi-queue AWS ENA guest driver and per-CPU shard runtime.
module netkraft.ena_sharded;

version (Unikraft)  : import core.atomic : MemoryOrder, atomicLoad, atomicOp, atomicStore;
import netkraft.meta.config : AppLimits;
import netkraft.net.flow_steer : FlowSteerConfig;
import netkraft.net.ipv4.arp : buildArpRequest;
import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.plat.unikraft.alloc : UkAllocator, UkAllocOps;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : bindUnikraftNetdev, NetdevQueue, NetdevShim, UkNetdevOps;
import netkraft.posix.shard : ShardSetT, SocketShardT;
import netkraft.posix.socket : bridgeClose, bridgeCreateOnShard,
    posixShardCount, posixShardForFd, READY_READABLE, SocketError, SocketType;

@safe @nogc nothrow:

private enum ushort HTTP_PORT = 8080;
version (NetKraftShards4)
    private enum ushort SHARD_COUNT = 4;
else version (NetKraftShards1)
    private enum ushort SHARD_COUNT = 1;
else
    private enum ushort SHARD_COUNT = 2;

/// ENA RX/TX descriptor ring depth per queue. [Ticket 8544104a75]
private enum ushort ENA_RING_DESC = 256;
private enum size_t REQ_BUF_CAP = 1024;
private enum size_t MAX_CHILDREN = AppLimits.maxTcp;
private static immutable ubyte[4] ANY_IP = [0, 0, 0, 0];
private static immutable ubyte[4] LOCAL_IP = [172, 31, 16, 153];
private static immutable ubyte[4] NETMASK = [255, 255, 240, 0];
private static immutable ubyte[4] GATEWAY_IP = [172, 31, 16, 1];

private extern (C) @nogc nothrow
{
    void* netkraft_ena_core_alloc(uint cpu);
    void* netkraft_uk_alloc_get_default();
    void* netkraft_uk_malloc(void* a, size_t size);
    void* netkraft_uk_calloc(void* a, size_t nmemb, size_t size);
    void* netkraft_uk_memalign(void* a, size_t alignment, size_t size);
    void netkraft_uk_free(void* a, void* ptr);
}

private void* enaAllocFn(void* ctx, size_t size) @system @nogc nothrow
{
    return netkraft_uk_malloc(ctx, size);
}

private void* enaCallocFn(void* ctx, size_t nmemb, size_t size) @system @nogc nothrow
{
    return netkraft_uk_calloc(ctx, nmemb, size);
}

private void* enaMemalignFn(void* ctx, size_t alignment, size_t size) @system @nogc nothrow
{
    return netkraft_uk_memalign(ctx, alignment, size);
}

private void enaFreeFn(void* ctx, void* ptr) @system @nogc nothrow
{
    netkraft_uk_free(ctx, ptr);
}

private UkAllocator wrapAlloc(void* raw) @trusted
{
    UkAllocOps ops;
    ops.ctx = raw;
    ops.allocFn = &enaAllocFn;
    ops.callocFn = &enaCallocFn;
    ops.memalignFn = &enaMemalignFn;
    ops.freeFn = &enaFreeFn;
    return UkAllocator.fromOps(ops);
}

/// Cache-aligned per-shard state owned exclusively by one CPU and queue.
align(64) private struct ShardWorkerState
{
    ubyte[2048] rxBuf;
    ubyte[512] tmpBuf;
    ubyte[2048] respBuf; // fits one padded /big response (ticket f68a61f8b4)
    int listenFd = -1;
    int[MAX_CHILDREN] children;
    ushort[MAX_CHILDREN] rxLen;
    uint[MAX_CHILDREN] connReqs;
    bool[MAX_CHILDREN] closePending; // response served; the close waits for a free txBuf
    bool[MAX_CHILDREN] pendingSegs; // the ring holds unsent response segments
    ubyte[REQ_BUF_CAP][MAX_CHILDREN] reqBuf;
    size_t childCount;

    ulong localRxFrames;
    ulong localTxFrames;
    ulong localArpRx;
    ulong localArpSynced;
    ulong localTcpAccepted;
    ulong localHttpServed;
    ulong localIoErrors;
    bool arpProbeSent;

    shared ulong rxFrames;
    shared ulong txFrames;
    shared ulong arpRx;
    shared ulong arpSynced;
    shared ulong tcpAccepted;
    shared ulong httpServed;
    shared ulong ioErrors;
}

private __gshared NetdevShim device;
private __gshared PlatformClock clock;
private __gshared NetdevQueue[SHARD_COUNT] queues;
private __gshared ShardSetT!(AppLimits, SHARD_COUNT) shardSet;
private __gshared ShardWorkerState[SHARD_COUNT] workers;

// rdtsc pump profile (ticket 5b38339046). Compiled in only with
// -d-version=ProfRdtsc. Each bucket counts calibrated TSC cycles:
// rx covers hold-retry, ARP sync, pollRx and ingest; tmr covers
// tickShardTimers; http covers serviceHttpShard; rdy covers
// deliverReadiness; hscan covers the app event-gate tests on
// children with no pending event; total spans the whole pass. The
// residual (total - rx - tmr - http - rdy - hscan) is flush and
// stats stores.
version (ProfRdtsc)
{
    extern (C) ulong netkraft_prof_rdtsc();

    // Per-shard profile counters. One cache-line padded struct per
    // shard: a neighbouring shard never shares a line with the bucket
    // it writes (the old ulong[SHARD_COUNT] arrays false-shared 4 ways).
    // The owning shard writes plain; CPU 0 snapshots with atomic loads
    // in netkraft_ena_get_prof. [Ticket 086e775c0b]
    align(64) private struct ProfShardState
    {
        shared ulong rx;
        shared ulong tmr;
        shared ulong http;
        shared ulong rdy; // deliverReadiness (583967efd0)
        shared ulong hscan; // app event-gate skips (583967efd0)
        // Per-call buckets for ticket 7aaa4d588c's exit gate: ing wraps
        // each table.ingest call, hsend each response send and stage.
        // The call counters let the report divide per frame and per req.
        shared ulong ing;
        shared ulong hsend;
        shared ulong ingCalls;
        shared ulong hsendCalls;
        shared ulong total;
    }

    static assert(ProfShardState.sizeof % 64 == 0); // no false sharing between elements

    __gshared ProfShardState[SHARD_COUNT] profStats;
    __gshared ulong profPairOverhead;

    private void profCalibrate() nothrow @nogc @trusted
    {
        ulong acc;
        ulong a = netkraft_prof_rdtsc();
        foreach (i; 0 .. 1024)
        {
            immutable ulong b = netkraft_prof_rdtsc();
            acc += b - a;
            a = b;
        }
        // One pair costs two rdtsc. The loop adds one rdtsc per
        // step, so the mean approximates one rdtsc.
        profPairOverhead = 2 * (acc / 1024);
    }

    private void profAdd(ref shared ulong bucket, ulong from, ulong to, ulong pairs) nothrow @nogc @trusted
    {
        immutable long d = cast(long)(to - from) - cast(long)(pairs * profPairOverhead);
        if (d > 0)
            atomicOp!"+="(bucket, cast(ulong) d);
    }
}

/// Reports the compiled shard count so the C side stays generic.
/// [Ticket a7cd39829e]
extern (C) ushort netkraft_ena_shard_count() @trusted
{
    return SHARD_COUNT;
}

/// Initializes ENA with 2 queues, 2 SocketShardT instances, and port 8080 listeners.
extern (C) int netkraft_ena_init(ushort numShards) @trusted
{
    if (numShards != SHARD_COUNT)
        return -1;

    UkNetdevOps ops;
    if (!bindUnikraftNetdev(0, ops))
        return -2;

    clock = PlatformClock.createDefault();
    device.setDriver(ops, UkAllocator.createDefault(), clock);

    foreach (ushort q; 0 .. SHARD_COUNT)
    {
        void* rawAlloc = netkraft_ena_core_alloc(q);
        if (rawAlloc is null)
            return -3;
        UkAllocator qAlloc = wrapAlloc(rawAlloc);
        if (!device.bindRxQueuePool(q, qAlloc) || !device.bindTxQueuePool(q, qAlloc))
            return -4;
    }

    // Ticket 8544104a75: ENA descriptor rings 256 deep per queue,
    // enough to ride out a full HTTP response burst without refill
    // stalls. Tunable through this constant.
    if (!device.init(ENA_RING_DESC, ENA_RING_DESC, SHARD_COUNT, SHARD_COUNT))
        return -5;
    if (!device.start())
        return -6;

    foreach (ushort q; 0 .. SHARD_COUNT)
    {
        if (!device.bindQueue(q, queues[q]))
            return -7;
    }

    Ipv4Config cfg;
    cfg.localIp = LOCAL_IP;
    cfg.netmask = NETMASK;
    cfg.gateway = GATEWAY_IP;
    cfg.localMac = device.macAddress();
    cfg.mtu = device.mtu();
    // Negotiate TX checksum offload once at bring-up from the cached
    // device features (ticket f68a61f8b4).
    cfg.txChecksumOffload = device.supportsChecksumOffload();
    cfg.txSegmentOffload = device.supportsSegmentOffload(); // ticket 81e97e63fb

    FlowSteerConfig steerCfg = FlowSteerConfig.hardwareTrust();
    if (!shardSet.init(SHARD_COUNT, cfg, steerCfg))
        return -9;
    if (!shardSet.registerAllWithBridge())
        return -10;

    if (posixShardCount() != SHARD_COUNT)
        return -11;
    // Adjacency and per-shard fd routing must hold for every shard.
    foreach (ushort s; 1 .. SHARD_COUNT)
        if (shardSet.shard(cast(ushort)(s - 1)).fdEnd() != shardSet.shard(s).fdBase())
            return -12;
    foreach (ushort s; 0 .. SHARD_COUNT)
    {
        if (posixShardForFd(shardSet.shard(s).fdBase()) != s)
            return -13;
    }

    foreach (ushort s; 0 .. SHARD_COUNT)
    {
        int probe = bridgeCreateOnShard(s, 1);
        if (probe < shardSet.shard(s).fdBase() || probe >= shardSet.shard(s).fdEnd())
            return -15;
        if (posixShardForFd(probe) != s)
            return -17;
        if (bridgeClose(probe, 0) != 0)
            return -18;
    }

    foreach (ushort s; 0 .. SHARD_COUNT)
    {
        auto sh = &shardSet.shard(s);
        int lfd = sh.table.socket(SocketType.stream);
        if (lfd < 0)
            return -20;
        if (sh.table.bind(lfd, ANY_IP, HTTP_PORT) != SocketError.ok)
            return -21;
        if (sh.table.listen(lfd, cast(int) sh.table.LISTEN_BACKLOG_MAX) != SocketError.ok)
            return -22;
        workers[s].listenFd = lfd;
    }

    version (ProfRdtsc)
        profCalibrate();

    return 0;
}

/// Scratch for the direct RX sink: the per-shard owners plus the
/// running clock the sink advances frame by frame. [Ticket 8544104a75]
private struct RxSinkCtx
{
    ushort sid;
    SocketShardT!AppLimits* sh;
    NetdevQueue* q;
    ShardWorkerState* w;
    ulong nowMs;
    bool paused;
}

/// Consumes one frame straight from the driver buffer (ticket 8544104a75):
/// counters, the stack ingest, and TX staging, all before the netbuf
/// returns. False reports TX backpressure: the poll stops, the rest of
/// the burst waits in the staging ring, and later frames wait on the
/// device.
private bool rxSinkDirect(void* ctx, const(ubyte)[] frame, ulong tsNs, bool hwCsumValid) @trusted
{
    auto c = cast(RxSinkCtx*) ctx;
    immutable ulong pktMs = tsNs / 1_000_000UL;
    if (pktMs > c.nowMs)
        c.nowMs = pktMs;
    c.w.localRxFrames += 1;
    if (frame.length >= 14 && frame[12] == 0x08 && frame[13] == 0x06)
        c.w.localArpRx += 1;

    version (ProfRdtsc) immutable ulong profIg0 = netkraft_prof_rdtsc();
    immutable size_t txLen = c.sh.ingest(frame, c.nowMs, c.sh.txBuf[], hwCsumValid);
    version (ProfRdtsc)
    {
        profAdd(profStats[c.sid].ing, profIg0, netkraft_prof_rdtsc(), 1);
        atomicOp!"+="(profStats[c.sid].ingCalls, 1UL);
    }
    if (txLen > 0)
    {
        c.w.localTxFrames += 1;
        immutable bool staged = c.sh.stageTxOrHold(*c.q, txLen);
        if (!staged)
            c.paused = true;
        return staged;
    }
    return true;
}

/// Runs one poll, ingest, timer, HTTP service, and flush cycle on one shard.
extern (C) int netkraft_ena_poll_shard(ushort sid, uint cpuId) @trusted
{
    if (sid >= SHARD_COUNT)
        return -1;

    auto sh = &shardSet.shard(sid);
    auto q = &queues[sid];
    auto w = &workers[sid];
    version (ProfRdtsc) immutable ulong profT0 = netkraft_prof_rdtsc();

    // TX backpressure retry (ticket 85f7fd8cdb): drain the queue first,
    // then stage the frame held by the last pass. While it stays held,
    // RX, timers, and the HTTP worker stay parked to keep TX order.
    if (sh.txHoldLen > 0)
    {
        q.flushAllTx();
        if (!sh.retryHeldTx(*q))
        {
            version (ProfRdtsc) immutable ulong profRd0 = netkraft_prof_rdtsc();
            sh.deliverReadiness();
            version (ProfRdtsc)
                profAdd(profStats[sid].rdy, profRd0, netkraft_prof_rdtsc(), 1);
            version (ProfRdtsc)
                profAdd(profStats[sid].total, profT0, netkraft_prof_rdtsc(), 1);
            return 0;
        }
    }

    immutable ulong synced = sh.syncArpUpdates();
    if (synced > 0)
    {
        w.localArpSynced += synced;
        atomicStore!(MemoryOrder.raw)(w.arpSynced, w.localArpSynced);
    }

    bool txPaused = false;
    if (sid == 0 && !w.arpProbeSent)
    {
        w.arpProbeSent = true;
        size_t arpLen;
        immutable ubyte[6] srcMac = device.macAddress();
        if (buildArpRequest(LOCAL_IP, srcMac, GATEWAY_IP, sh.txBuf[], arpLen) && arpLen > 0)
        {
            w.localTxFrames += 1;
            txPaused = !sh.stageTxOrHold(*q, arpLen);
        }
    }

    // Ticket 8544104a75: deliver frames straight to the stack from the
    // driver buffers, skipping both staging copies. The ring loop drains
    // leftovers first: a TX pause staged them, and they predate anything
    // the next direct poll delivers.
    ulong nowMs = clock.monotonicMs();
    size_t len;
    ulong tsNs;
    bool hwCsumValid;
    while (!txPaused && q.recvPacketChecked(w.rxBuf[], len, tsNs, hwCsumValid))
    {
        immutable ulong pktMs = tsNs / 1_000_000UL;
        if (pktMs > nowMs)
            nowMs = pktMs;
        w.localRxFrames += 1;
        if (len >= 14 && w.rxBuf[12] == 0x08 && w.rxBuf[13] == 0x06)
            w.localArpRx += 1;

        version (ProfRdtsc) immutable ulong profIg0 = netkraft_prof_rdtsc();
        immutable size_t txLen = sh.ingest(w.rxBuf[0 .. len], nowMs, sh.txBuf[], hwCsumValid);
        version (ProfRdtsc)
        {
            profAdd(profStats[sid].ing, profIg0, netkraft_prof_rdtsc(), 1);
            atomicOp!"+="(profStats[sid].ingCalls, 1UL);
        }
        if (txLen > 0)
        {
            w.localTxFrames += 1;
            txPaused = !sh.stageTxOrHold(*q, txLen);
        }
    }

    RxSinkCtx sinkCtx;
    sinkCtx.sid = sid;
    sinkCtx.sh = sh;
    sinkCtx.q = q;
    sinkCtx.w = w;
    sinkCtx.nowMs = nowMs;
    if (!txPaused)
    {
        q.pollRxDirect(&rxSinkDirect, &sinkCtx, 32);
        if (sinkCtx.paused)
            txPaused = true;
    }
    if (q.hasIoError())
    {
        w.localIoErrors += 1;
        atomicStore!(MemoryOrder.raw)(w.ioErrors, w.localIoErrors);
        version (ProfRdtsc)
            profAdd(profStats[sid].total, profT0, netkraft_prof_rdtsc(), 1);
        return -3;
    }
    if (sinkCtx.nowMs > nowMs)
        nowMs = sinkCtx.nowMs;

    version (ProfRdtsc) immutable ulong profT1 = netkraft_prof_rdtsc();
    version (ProfRdtsc)
        profAdd(profStats[sid].rx, profT0, profT1, 1);

    if (!txPaused && sh.tickShardTimers(*q, nowMs) != 0)
    {
        version (ProfRdtsc)
            profAdd(profStats[sid].total, profT0, netkraft_prof_rdtsc(), 1);
        return -1; // queue mismatch: a setup error, not backpressure
    }
    version (ProfRdtsc) immutable ulong profT2 = netkraft_prof_rdtsc();
    version (ProfRdtsc)
        profAdd(profStats[sid].tmr, profT1, profT2, 1);

    if (!txPaused)
        serviceHttpShard(sid, cpuId, *sh, *q, *w, nowMs);
    version (ProfRdtsc) immutable ulong profT3 = netkraft_prof_rdtsc();
    version (ProfRdtsc)
        profAdd(profStats[sid].http, profT2, profT3, 1);

    sh.flushQueueTx(*q);

    version (ProfRdtsc) immutable ulong profRd1 = netkraft_prof_rdtsc();
    sh.deliverReadiness();
    version (ProfRdtsc)
        profAdd(profStats[sid].rdy, profRd1, netkraft_prof_rdtsc(), 1);

    atomicStore!(MemoryOrder.raw)(w.rxFrames, w.localRxFrames);
    atomicStore!(MemoryOrder.raw)(w.txFrames, w.localTxFrames);
    atomicStore!(MemoryOrder.raw)(w.arpRx, w.localArpRx);
    atomicStore!(MemoryOrder.raw)(w.tcpAccepted, w.localTcpAccepted);
    atomicStore!(MemoryOrder.raw)(w.httpServed, w.localHttpServed);
    version (ProfRdtsc)
        profAdd(profStats[sid].total, profT0, netkraft_prof_rdtsc(), 2);
    return 0;
}

/// Copies atomic stat counters for shard sid into caller pointers.
extern (C) void netkraft_ena_get_stats(ushort sid, ulong* rx, ulong* tx,
        ulong* arpRx, ulong* arpSync, ulong* tcpAcc, ulong* httpOk, ulong* ioerr) @trusted
{
    if (sid >= SHARD_COUNT)
        return;

    auto w = &workers[sid];
    *rx = atomicLoad!(MemoryOrder.raw)(w.rxFrames);
    *tx = atomicLoad!(MemoryOrder.raw)(w.txFrames);
    *arpRx = atomicLoad!(MemoryOrder.raw)(w.arpRx);
    *arpSync = atomicLoad!(MemoryOrder.raw)(w.arpSynced);
    *tcpAcc = atomicLoad!(MemoryOrder.raw)(w.tcpAccepted);
    *httpOk = atomicLoad!(MemoryOrder.raw)(w.httpServed);
    *ioerr = atomicLoad!(MemoryOrder.raw)(w.ioErrors);
}

/// Copies calibrated rdtsc bucket cycles for shard sid. The plain
/// build reports zeros. See the profile block above (tickets
/// 5b38339046 and 583967efd0).
extern (C) void netkraft_ena_get_prof(ushort sid, ulong* rx, ulong* tmr,
        ulong* http, ulong* rdy, ulong* hscan, ulong* total, ulong* ing,
        ulong* hsend, ulong* ingCalls, ulong* hsendCalls, ulong* fastTry,
        ulong* fastHit, ulong* fastDataHit) @trusted
{
    version (ProfRdtsc)
    {
        if (sid >= SHARD_COUNT)
        {
            *rx = 0;
            *tmr = 0;
            *http = 0;
            *rdy = 0;
            *hscan = 0;
            *total = 0;
            *ing = 0;
            *hsend = 0;
            *ingCalls = 0;
            *hsendCalls = 0;
            *fastTry = 0;
            *fastHit = 0;
            *fastDataHit = 0;
            return;
        }
        // Snapshot with relaxed atomic loads: each shard writes only
        // its own padded struct, so a torn or stale plain read is the
        // only remaining hazard. [Ticket 086e775c0b]
        auto ps = &profStats[sid];
        *rx = atomicLoad!(MemoryOrder.raw)(ps.rx);
        *tmr = atomicLoad!(MemoryOrder.raw)(ps.tmr);
        *http = atomicLoad!(MemoryOrder.raw)(ps.http);
        *rdy = atomicLoad!(MemoryOrder.raw)(ps.rdy);
        *hscan = atomicLoad!(MemoryOrder.raw)(ps.hscan);
        *total = atomicLoad!(MemoryOrder.raw)(ps.total);
        *ing = atomicLoad!(MemoryOrder.raw)(ps.ing);
        *hsend = atomicLoad!(MemoryOrder.raw)(ps.hsend);
        *ingCalls = atomicLoad!(MemoryOrder.raw)(ps.ingCalls);
        *hsendCalls = atomicLoad!(MemoryOrder.raw)(ps.hsendCalls);
        // Fast-path share of the in-order event class (7aaa4d588c)
        // lives on the socket table.
        auto ft = &shardSet.shard(sid).table;
        *fastTry = ft.profFastTry;
        *fastHit = ft.profFastHit;
        *fastDataHit = ft.profFastDataHit;
        return;
    }
    else
    {
        *rx = 0;
        *tmr = 0;
        *http = 0;
        *rdy = 0;
        *hscan = 0;
        *total = 0;
        *ing = 0;
        *hsend = 0;
        *ingCalls = 0;
        *hsendCalls = 0;
        *fastTry = 0;
        *fastHit = 0;
        *fastDataHit = 0;
    }
}

/// Flushes segments the socket TX ring still holds unsent after a
/// send queued the whole response. One send call moves at most one
/// segment onto the wire (ticket f68a61f8b4: the sample learned this
/// on EC2, where a padded response stalled after its first segment).
/// Empty sends flush the rest. True when the ring has nothing left
/// to move; false when staging hit queue saturation and the socket
/// still holds segments.
private bool pumpQueuedSegments(S, Q)(ref S sh, ref Q q, ref ShardWorkerState w, int fd, ulong nowMs) @trusted
{
    while (sh.txHoldLen == 0)
    {
        size_t wrote, txLen;
        immutable auto err = sh.table.send(fd, null, nowMs, sh.txBuf[], wrote, txLen);
        if (txLen == 0)
            return true; // ring drained
        if (err != SocketError.ok)
            return true; // socket gone: nothing left to pump
        w.localTxFrames += 1;
        if (!sh.stageTxOrHold(q, txLen))
            return false; // held: retry the rest on the next pass
    }
    return false; // another frame is held: retry after it drains
}

private bool serviceHttpShard(S, Q)(ushort sid, uint cpuId, ref S sh, ref Q q,
        ref ShardWorkerState w, ulong nowMs) @trusted
{
    // Ticket 583967efd0: the table marks every descriptor whose
    // readiness may have moved. The loop visits only marked
    // descriptors and consumes the mark after it drains one.
    if (w.listenFd >= 0 && sh.table.hasPendingEvent(w.listenFd))
    {
        while ((sh.table.ready(w.listenFd) & READY_READABLE) != 0)
        {
            int child;
            ubyte[4] peerIp;
            ushort peerPort;
            if (sh.table.accept(w.listenFd, child, peerIp, peerPort) != SocketError.ok)
                break;
            if (w.childCount < MAX_CHILDREN)
            {
                immutable size_t idx = w.childCount++;
                w.children[idx] = child;
                w.rxLen[idx] = 0;
                w.connReqs[idx] = 0;
                w.closePending[idx] = false;
                w.pendingSegs[idx] = false;
                w.localTcpAccepted += 1;
            }
            else
            {
                size_t closeTx;
                sh.table.close(child, nowMs, sh.txBuf[], closeTx);
                if (closeTx > 0)
                {
                    w.localTxFrames += 1;
                    if (!sh.stageTxOrHold(q, closeTx))
                        return false; // held: stop staging this pass
                }
            }
        }
        sh.table.takePendingEvent(w.listenFd); // backlog drained
    }

    size_t idx = 0;
    while (idx < w.childCount)
    {
        immutable int fd = w.children[idx];
        bool done = w.closePending[idx]; // served on the last pass: close now

        // Ticket f68a61f8b4: finish a queued multi-segment response
        // before any new event on this descriptor.
        if (!done && w.pendingSegs[idx] && sh.txHoldLen == 0)
        {
            if (pumpQueuedSegments(sh, q, w, fd, nowMs))
                w.pendingSegs[idx] = false;
            else
                return false; // [Ticket d5be86a34a] held frame owns sh.txBuf
        }

        if (!done)
        {
            // Ticket 583967efd0: the gate test is the whole scan
            // cost. The hscan bucket charges one pair to it.
            version (ProfRdtsc) immutable ulong profHs0 = netkraft_prof_rdtsc();
            if (!sh.table.hasPendingEvent(fd))
            {
                version (ProfRdtsc)
                    profAdd(profStats[sid].hscan, profHs0, netkraft_prof_rdtsc(), 1);
                idx += 1; // no marked event: ready() cannot have moved
                continue;
            }
        }

        while (!done && (sh.table.ready(fd) & READY_READABLE) != 0)
        {
            size_t n;
            immutable auto err = sh.table.recv(fd, w.tmpBuf[], n);
            if (err == SocketError.ok && n > 0)
            {
                immutable size_t avail = REQ_BUF_CAP - w.rxLen[idx];
                if (n > avail)
                {
                    done = true;
                    break;
                }
                w.reqBuf[idx][w.rxLen[idx] .. w.rxLen[idx] + n] = w.tmpBuf[0 .. n];
                w.rxLen[idx] = cast(ushort)(w.rxLen[idx] + n);

                immutable size_t hdrEnd = findHeaderEnd(w.reqBuf[idx][0 .. w.rxLen[idx]]);
                if (hdrEnd > 0)
                {
                    immutable bool closeConn = wantsClose(w.reqBuf[idx][0 .. hdrEnd]);
                    w.connReqs[idx] += 1;
                    w.localHttpServed += 1;

                    // Ticket f68a61f8b4: /big pads the body past one MSS so a
                    // single send segments on the wire. The EC2 gate
                    // needs multi-KB traffic for the TX seed path.
                    immutable bool bigReq = containsCi(w.reqBuf[idx][0 .. hdrEnd], "get /big");
                    immutable size_t respLen = buildHttpResponse(w.respBuf[], sid, cpuId, sid,
                            w.connReqs[idx], w.localHttpServed, closeConn, bigReq ? 1792 : 0);
                    size_t wrote, txLen;
                    version (ProfRdtsc) immutable ulong profHsnd0 = netkraft_prof_rdtsc();
                    immutable auto sendErr = sh.table.send(fd,
                            w.respBuf[0 .. respLen], nowMs, sh.txBuf[], wrote, txLen);
                    bool holdStop = false;
                    if (txLen > 0)
                    {
                        w.localTxFrames += 1;
                        holdStop = !sh.stageTxOrHold(q, txLen);
                    }
                    version (ProfRdtsc)
                    {
                        // hsend as the ticket defines it: send plus stage.
                        profAdd(profStats[sid].hsend, profHsnd0, netkraft_prof_rdtsc(), 1);
                        atomicOp!"+="(profStats[sid].hsendCalls, 1UL);
                    }
                    if (sendErr != SocketError.ok || wrote < respLen)
                    {
                        done = true;
                        break;
                    }

                    // Ticket f68a61f8b4: the send queued the whole
                    // response but moved one segment. Flush the rest
                    // now, or after the held frame drains.
                    if (holdStop)
                        w.pendingSegs[idx] = true;
                    else
                        w.pendingSegs[idx] = !pumpQueuedSegments(sh, q, w, fd, nowMs);

                    if (closeConn)
                    {
                        if (w.pendingSegs[idx] || sh.txHoldLen > 0)
                        {
                            // Serve the FIN after the ring drains.
                            w.closePending[idx] = true;
                            w.rxLen[idx] = 0; // request consumed
                            // A held frame owns sh.txBuf: stop here, or the
                            // next child stages onto it and drops the frame.
                            return false; // [Ticket 086e775c0b]
                        }
                        done = true;
                        break;
                    }

                    immutable size_t rem = w.rxLen[idx] - hdrEnd;
                    if (rem > 0)
                    {
                        foreach (k; 0 .. rem)
                            w.reqBuf[idx][k] = w.reqBuf[idx][hdrEnd + k];
                    }
                    w.rxLen[idx] = cast(ushort) rem;
                    if (holdStop || sh.txHoldLen > 0)
                        return false; // [Ticket d5be86a34a] held frame owns sh.txBuf
                }
                continue;
            }

            if (err == SocketError.ok || err == SocketError.closed
                    || err == SocketError.connRefused || err == SocketError.timeout)
                done = true;
            break;
        }

        if (done)
        {
            // txBuf carries a frame waiting for a queue slot: writing
            // the FIN here would overwrite it. Close on the next pass.
            if (sh.txHoldLen > 0)
            {
                w.closePending[idx] = true; // request served; retry the close
                return false;
            }
            if (w.pendingSegs[idx])
            {
                // Ticket f68a61f8b4: the FIN goes after the data. The
                // fd pump is the fast path; ticket 2b0ac86a6b moved
                // the guarantee into the stack, so a close here while
                // bytes stay queued only trades pump speed, not
                // correctness.
                if (!pumpQueuedSegments(sh, q, w, fd, nowMs))
                    return false; // [Ticket d5be86a34a] held frame owns sh.txBuf
                w.pendingSegs[idx] = false;
            }
            size_t closeTx;
            sh.table.close(fd, nowMs, sh.txBuf[], closeTx);
            bool finHeld = false;
            if (closeTx > 0)
            {
                w.localTxFrames += 1;
                // Ticket 2b0ac86a6b: the FIN state lives in the table
                // once close() ran. A queue-full hold keeps the frame
                // in the shard tx hold, retried by the shard pump, so
                // the child entry can go. [Ticket 086e775c0b] The hold
                // owns sh.txBuf: stop visiting children until it drains.
                finHeld = !sh.stageTxOrHold(q, closeTx);
            }
            removeChild(w, idx);
            if (finHeld)
                return false;
            continue;
        }
        sh.table.takePendingEvent(fd); // drained: the ring reported wouldBlock
        idx += 1;
    }
    return true;
}

private void removeChild(ref ShardWorkerState w, size_t idx) @safe @nogc nothrow
{
    foreach (j; idx .. w.childCount - 1)
    {
        w.children[j] = w.children[j + 1];
        w.rxLen[j] = w.rxLen[j + 1];
        w.connReqs[j] = w.connReqs[j + 1];
        w.closePending[j] = w.closePending[j + 1];
        w.pendingSegs[j] = w.pendingSegs[j + 1];
        w.reqBuf[j][] = w.reqBuf[j + 1][];
    }
    w.childCount -= 1;
}

private size_t findHeaderEnd(const(ubyte)[] data) pure @safe @nogc nothrow
{
    if (data.length < 4)
        return 0;
    foreach (i; 0 .. data.length - 3)
    {
        if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n')
            return i + 4;
    }
    return 0;
}

private ubyte asciiLower(ubyte c) pure @safe @nogc nothrow
{
    if (c >= 'A' && c <= 'Z')
        return cast(ubyte)(c + ('a' - 'A'));
    return c;
}

private bool containsCi(const(ubyte)[] hay, string needle) pure @safe @nogc nothrow
{
    if (needle.length == 0 || hay.length < needle.length)
        return false;
    foreach (i; 0 .. hay.length - needle.length + 1)
    {
        bool match = true;
        foreach (j; 0 .. needle.length)
        {
            if (asciiLower(hay[i + j]) != asciiLower(cast(ubyte) needle[j]))
            {
                match = false;
                break;
            }
        }
        if (match)
            return true;
    }
    return false;
}

private bool wantsClose(const(ubyte)[] hdr) pure @safe @nogc nothrow
{
    if (containsCi(hdr, "connection: close"))
        return true;
    if (containsCi(hdr, "http/1.0") && !containsCi(hdr, "connection: keep-alive"))
        return true;
    return false;
}

private size_t appendStr(ubyte[] dst, size_t pos, string s) pure @safe @nogc nothrow
{
    foreach (c; s)
    {
        if (pos >= dst.length)
            return pos;
        dst[pos++] = cast(ubyte) c;
    }
    return pos;
}

private size_t appendUlong(ubyte[] dst, size_t pos, ulong val) pure @safe @nogc nothrow
{
    ubyte[24] rev;
    size_t n = 0;
    if (val == 0)
        rev[n++] = '0';
    else
    {
        ulong v = val;
        while (v > 0)
        {
            rev[n++] = cast(ubyte)('0' + (v % 10));
            v /= 10;
        }
    }
    foreach_reverse (i; 0 .. n)
    {
        if (pos >= dst.length)
            return pos;
        dst[pos++] = rev[i];
    }
    return pos;
}

/// Writes the fixed response header into dst at pos and returns the new
/// position. contentLength names the body bytes that follow it.
/// [Ticket f20b7138d2]
private size_t appendHttpHeader(ubyte[] dst, size_t pos, ulong contentLength, bool closeConn) pure @safe @nogc nothrow
{
    pos = appendStr(dst, pos, "HTTP/1.1 200 OK\r\n");
    pos = appendStr(dst, pos, "Content-Type: text/plain\r\n");
    pos = appendStr(dst, pos, "Content-Length: ");
    pos = appendUlong(dst, pos, contentLength);
    pos = appendStr(dst, pos, "\r\n");
    pos = appendStr(dst, pos, closeConn ? "Connection: close\r\n" : "Connection: keep-alive\r\n");
    pos = appendStr(dst, pos, "\r\n");
    return pos;
}

private size_t buildHttpResponse(ubyte[] dst, ushort sid, uint cpuId, ushort qid,
        uint connReq, ulong totalServed, bool closeConn, size_t padLen) pure @safe @nogc nothrow
{
    ubyte[128] bodyBuf;
    size_t blen = 0;
    blen = appendStr(bodyBuf[], blen, "shard=");
    blen = appendUlong(bodyBuf[], blen, sid);
    blen = appendStr(bodyBuf[], blen, " cpu=");
    blen = appendUlong(bodyBuf[], blen, cpuId);
    blen = appendStr(bodyBuf[], blen, " qid=");
    blen = appendUlong(bodyBuf[], blen, qid);
    blen = appendStr(bodyBuf[], blen, " req=");
    blen = appendUlong(bodyBuf[], blen, connReq);
    blen = appendStr(bodyBuf[], blen, " total=");
    blen = appendUlong(bodyBuf[], blen, totalServed);
    if (padLen > 0)
        blen = appendStr(bodyBuf[], blen, " big=1"); // self-report: the
    // EC2 gate reads this marker to confirm the server took the /big
    // branch. [Ticket f68a61f8b4]
    blen = appendStr(bodyBuf[], blen, "\n");

    // The header shares dst with the body and the padding, so the
    // padding budget is what is left after the header, not a fixed
    // constant. Measure the header once into scratch, clamp to the real
    // room, then write it with the length this call really emits.
    // Content-Length then equals the bytes that follow, so a keep-alive
    // stream cannot desync. The scratch bound covers every header this
    // writer can emit: fixed text plus one ulong. [Ticket f20b7138d2]
    ubyte[160] headBuf;
    immutable size_t hlen = appendHttpHeader(headBuf[], 0, blen + padLen, closeConn);
    immutable size_t room = dst.length > hlen ? dst.length - hlen : 0;
    if (blen > room)
        blen = room;
    if (padLen > room - blen)
        padLen = room - blen; // one ring write, still multi-segment on the wire

    size_t pos = appendHttpHeader(dst, 0, blen + padLen, closeConn);
    foreach (i; 0 .. blen)
    {
        if (pos >= dst.length)
            break;
        dst[pos++] = bodyBuf[i];
    }
    foreach (i; 0 .. padLen)
    {
        if (pos >= dst.length)
            break;
        dst[pos++] = 'x';
    }
    return pos;
}
