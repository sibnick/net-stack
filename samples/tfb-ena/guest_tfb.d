/// Multi-queue ENA runtime for the TFB C app.
///
/// Each worker owns one queue shard and CPU. The C app opens listeners
/// and serves HTTP. The D module owns the netdev, ARP bus, and TCP pump.
/// [Ticket a7d9814650]
///
/// The pump follows `samples/ena-sharded/guest_ena.d`. It retries held
/// TX, syncs ARP, polls and ingests RX, runs timers, flushes TX, and
/// publishes readiness through `SocketShardT.pumpQueue`.
module netkraft.tfb_ena;

version (Unikraft)  : import core.atomic : MemoryOrder, atomicLoad, atomicStore;
import netkraft.meta.config : AppLimits;
import netkraft.net.flow_steer : FlowSteerConfig;
import netkraft.net.ipv4.arp : buildArpRequest;
import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.plat.unikraft.alloc : UkAllocator, UkAllocOps;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : bindUnikraftNetdev, NetdevQueue, NetdevShim, UkNetdevOps;
import netkraft.posix.shard : ShardSetT, SocketShardT;
import netkraft.posix.socket : GlueFlush, TxOffloadMark, bridgeClose,
    bridgeCreateOnShard, posixShardCount, posixShardForFd;

@safe @nogc nothrow:

version (NetKraftShards1)
    private enum ushort SHARD_COUNT = 1;
else version (NetKraftShards4)
    private enum ushort SHARD_COUNT = 4;
else
    private enum ushort SHARD_COUNT = 2;

/// Netdev descriptor ring depth per queue. The ENA lens rides out a
/// full response burst at this depth without refill stalls. The QEMU
/// lens stays on the shim default: virtio-net-pci carries 256 ring
/// slots, and a split virtqueue must keep one slot free, so requesting
/// 256 fills the avail ring to the ambiguous edge and the device stops
/// delivering after one frame.
version (TfbEc2)
    private enum ushort RING_DESC = 256;
else
    private enum ushort RING_DESC = 64;

/// Address defaults. The QEMU lens takes the user-netting pair the
/// integration gate uses. The EC2 lens takes the benchmark subnet.
/// Both are overridable at boot through netkraft_tfb_set_ip.
version (TfbEc2)
{
    private __gshared ubyte[4] localIp = [172, 31, 16, 153];
    private __gshared ubyte[4] netmask = [255, 255, 240, 0];
    private __gshared ubyte[4] gatewayIp = [172, 31, 16, 1];
}
else
{
    private __gshared ubyte[4] localIp = [10, 0, 2, 15];
    private __gshared ubyte[4] netmask = [255, 255, 255, 0];
    private __gshared ubyte[4] gatewayIp = [10, 0, 2, 2];
}

private static immutable ubyte[4] ANY_IP = [0, 0, 0, 0];

private extern (C) @nogc nothrow
{
    void* netkraft_tfb_core_alloc(uint cpu);
    void* netkraft_uk_alloc_get_default();
    void* netkraft_uk_malloc(void* a, size_t size);
    void* netkraft_uk_calloc(void* a, size_t nmemb, size_t size);
    void* netkraft_uk_memalign(void* a, size_t alignment, size_t size);
    void netkraft_uk_free(void* a, void* ptr);
    void netkraft_posix_wake_shard(int shardId, int fd, int evset, int evclr);
}

private void* allocFn(void* ctx, size_t size) @system @nogc nothrow
{
    return netkraft_uk_malloc(ctx, size);
}

private void* callocFn(void* ctx, size_t nmemb, size_t size) @system @nogc nothrow
{
    return netkraft_uk_calloc(ctx, nmemb, size);
}

private void* memalignFn(void* ctx, size_t alignment, size_t size) @system @nogc nothrow
{
    return netkraft_uk_memalign(ctx, alignment, size);
}

private void freeFn(void* ctx, void* ptr) @system @nogc nothrow
{
    netkraft_uk_free(ctx, ptr);
}

private UkAllocator wrapAlloc(void* raw) @trusted
{
    UkAllocOps ops;
    ops.ctx = raw;
    ops.allocFn = &allocFn;
    ops.callocFn = &callocFn;
    ops.memalignFn = &memalignFn;
    ops.freeFn = &freeFn;
    return UkAllocator.fromOps(ops);
}

/// Cache-aligned per-shard state. One CPU and one queue own it, so the
/// local counters need no lock. The shared copies exist so another
/// core can read the heartbeat without a torn read. [Ticket a7d9814650]
align(64) private struct ShardWorkerState
{
    bool arpProbeSent;

    // Atomic snapshots of SocketShardT.stats, refreshed each poll
    // pass, so another core can read the heartbeat without a torn
    // read. rxFrames, txFrames, rxMissteered, timerFirings, and
    // wakeEvents are the shard's own counters.
    shared ulong statsRx;
    shared ulong statsTx;
    shared ulong statsMissteer;
    shared ulong statsTimers;
    shared ulong statsWakes;
    shared ulong ioErrors;
}

private __gshared NetdevShim device;
private __gshared PlatformClock clock;
private __gshared NetdevQueue[SHARD_COUNT] queues;
private __gshared ShardSetT!(AppLimits, SHARD_COUNT) shardSet;
private __gshared ShardWorkerState[SHARD_COUNT] workers;

/// TX sink for output that a libc call produced. The bridge emits
/// frames through the sink the shard registered with. The plain
/// `registerAllWithBridge` registers none: safe for a D worker that
/// stages every frame in the pump, but this app sends from C, so a
/// bridge frame needs a home. Without a sink the bridge drops the
/// frame, the bytes wait in the socket ring, and the retry clock
/// moves one segment per second. The sink stages into the shard's
/// own queue and carries the offload mark the table left behind for
/// that frame. A full ring gets one flush and retry now; the pass
/// flushes again moments later. [Ticket a7d9814650]
private int shardBridgeTx(ushort SID)(const(ubyte)* data, size_t len) @trusted @nogc nothrow
{
    immutable TxOffloadMark mark = shardSet.shard(SID).table.takeTxOffload();
    const(ubyte)* frame = cast(const(ubyte)*) data;
    while (true)
    {
        static if (__traits(hasMember, NetdevQueue, "stageTxGso"))
        {
            if (mark.gsoTcp4 && queues[SID].stageTxGso(frame[0 .. len], mark.seed, mark.gsoSize))
                return 1;
        }
        if (queues[SID].stageTxBatched(frame[0 .. len], mark.seed))
            return 1;
        if (queues[SID].flushAllTx() == 0)
            return 0; // the device takes nothing: the bridge holds the frame
    }
}

/// Routes readiness changes through the shard-owned POSIX socket handle.
private void tfbWake(int sid, int fd, int evset, int evclr, void* ctx) @trusted @nogc nothrow
{
    cast(void) ctx;
    netkraft_posix_wake_shard(sid, fd, evset, evclr);
}

/// The per-shard sink table for `registerAllWithBridge`.
private GlueFlush[SHARD_COUNT] bridgeSinks() @trusted
{
    GlueFlush[SHARD_COUNT] sinks;
    static foreach (s; 0 .. SHARD_COUNT)
        sinks[s] = &shardBridgeTx!(cast(ushort) s);
    return sinks;
}

/// Every sink above claims the full offload mark and stages GSO
/// frames through the queue, so each shard declares GSO acceptance
/// and keeps segmentation offload on a TSO4 device. [Ticket b6e694596f]
private bool[SHARD_COUNT] bridgeSinkGsoCaps() @safe @nogc nothrow pure
{
    bool[SHARD_COUNT] caps;
    caps[] = true;
    return caps;
}

/// Reports the compiled shard count so the C side stays generic.
extern (C) ushort netkraft_tfb_shard_count() @trusted
{
    return SHARD_COUNT;
}

/// Overrides the compiled-in address before init. Boot words use this
/// so one kernel image runs on both the QEMU lens and a target with
/// another address. Pass a null pointer to keep the compiled value.
extern (C) void netkraft_tfb_set_ip(const(ubyte)* ip, const(ubyte)* mask, const(ubyte)* gw) @trusted
{
    if (ip !is null)
        localIp[] = ip[0 .. 4][];
    if (mask !is null)
        netmask[] = mask[0 .. 4][];
    if (gw !is null)
        gatewayIp[] = gw[0 .. 4][];
}

/// Brings the netdev, the stack, and the shard set up. Opens no
/// listener: the C app opens its own on its own shard.
extern (C) int netkraft_tfb_init(ushort numShards) @trusted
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
        void* rawAlloc = netkraft_tfb_core_alloc(q);
        if (rawAlloc is null)
            return -3;
        UkAllocator qAlloc = wrapAlloc(rawAlloc);
        if (!device.bindRxQueuePool(q, qAlloc) || !device.bindTxQueuePool(q, qAlloc))
            return -4;
    }

    if (!device.init(RING_DESC, RING_DESC, SHARD_COUNT, SHARD_COUNT))
        return -5;
    if (!device.start())
        return -6;

    foreach (ushort q; 0 .. SHARD_COUNT)
    {
        if (!device.bindQueue(q, queues[q]))
            return -7;
    }

    Ipv4Config cfg;
    cfg.localIp = localIp;
    cfg.netmask = netmask;
    cfg.gateway = gatewayIp;
    cfg.localMac = device.macAddress();
    cfg.mtu = device.mtu();
    // Negotiate the offloads once at bring-up from the cached device
    // features (tickets f68a61f8b4 and 81e97e63fb).
    cfg.txChecksumOffload = device.supportsChecksumOffload();
    cfg.txSegmentOffload = device.supportsSegmentOffload();

    // Hardware RSS decides which queue a flow lands on. Each shard
    // serves its own queues, so the stack must trust that choice
    // instead of re-steering in software.
    FlowSteerConfig steerCfg = FlowSteerConfig.hardwareTrust();
    if (!shardSet.init(SHARD_COUNT, cfg, steerCfg))
        return -9;
    if (!shardSet.registerAllWithBridge(bridgeSinks(), &tfbWake, null, bridgeSinkGsoCaps()))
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

    // A socket created on a shard must land inside that shard's fd
    // range. This is the routing the C worker relies on after it binds
    // its thread to the shard.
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

    return 0;
}

/// Runs one pass on one shard. `pumpQueue` is the library cycle: TX
/// hold retry, ARP sync, driver pollRx with the ingest it carries,
/// socket timers, TX flush, and the readiness publish. Call it from
/// the thread that owns shard sid, on the CPU that owns queue sid.
///
/// The publish is what makes the app's epoll work: core posix-socket
/// files carry no poll hook, so this pass is the only event source
/// those descriptors get. [Ticket a7d9814650]
///
/// TX backpressure is not an error. The cycle parks the pass on a
/// held frame and retries it on a later pass. Treating the refusal as
/// fatal stops the pump (ticket 78729e6f79).
extern (C) int netkraft_tfb_poll_shard(ushort sid, uint cpuId) @trusted
{
    cast(void) cpuId; // the owner thread is already pinned to this CPU
    if (sid >= SHARD_COUNT)
        return -1;

    auto sh = &shardSet.shard(sid);
    auto q = &queues[sid];
    auto w = &workers[sid];

    immutable ulong synced = sh.syncArpUpdates();
    cast(void) synced; // the sync keeps its own counters in shard stats

    if (sid == 0 && !w.arpProbeSent)
    {
        // One gateway request starts ARP for the whole host. The pump
        // flushes it this pass. The other shards learn the adjacency
        // through the ARP bus the cycle syncs each pass.
        w.arpProbeSent = true;
        size_t arpLen;
        immutable ubyte[6] srcMac = device.macAddress();
        if (buildArpRequest(localIp, srcMac, gatewayIp, sh.txBuf[], arpLen) && arpLen > 0)
            sh.stageTxOrHold(*q, arpLen);
    }

    // The library cycle: TX hold retry, driver pollRx with the ingest
    // it carries, socket timers, TX flush, and the readiness publish.
    immutable ulong nowMs = clock.monotonicMs();
    int rc = sh.pumpQueue(*q, nowMs);
    if (q.hasIoError())
    {
        atomicStore!(MemoryOrder.raw)(w.ioErrors, atomicLoad!(MemoryOrder.raw)(w.ioErrors) + 1);
        return -3;
    }
    atomicStore!(MemoryOrder.raw)(w.statsRx, sh.stats.rxFrames);
    atomicStore!(MemoryOrder.raw)(w.statsTx, sh.stats.txFrames);
    atomicStore!(MemoryOrder.raw)(w.statsMissteer, sh.stats.rxMissteered);
    atomicStore!(MemoryOrder.raw)(w.statsTimers, sh.stats.timerFirings);
    atomicStore!(MemoryOrder.raw)(w.statsWakes, sh.stats.wakeEvents);
    return rc;
}

/// Copies the atomic counters for shard sid into caller pointers. The
/// values are the shard's own stats: rx and tx frames, frames the
/// steering dropped, timer firings, and readiness publishes. The wake
/// count is the retry-path signal [Ticket d1d7572392] reads.
extern (C) void netkraft_tfb_get_stats(ushort sid, ulong* rx, ulong* tx,
        ulong* missteer, ulong* timers, ulong* wakes, ulong* ioerr) @trusted
{
    if (sid >= SHARD_COUNT)
        return;

    auto w = &workers[sid];
    *rx = atomicLoad!(MemoryOrder.raw)(w.statsRx);
    *tx = atomicLoad!(MemoryOrder.raw)(w.statsTx);
    *missteer = atomicLoad!(MemoryOrder.raw)(w.statsMissteer);
    *timers = atomicLoad!(MemoryOrder.raw)(w.statsTimers);
    *wakes = atomicLoad!(MemoryOrder.raw)(w.statsWakes);
    *ioerr = atomicLoad!(MemoryOrder.raw)(w.ioErrors);
}
