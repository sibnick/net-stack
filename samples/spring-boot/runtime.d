/// Dynamic 1..4-queue hardware-MQ NetKraft FFM runtime for Spring Boot WebFlux.
///
/// Auto-negotiates activeShards = clamp(min(maxRxQueues, maxTxQueues), 1, 4)
/// and binds each virtio-net hardware queue 1-to-1 to a .bss (= void)
/// SocketShardT!SpringShardLimits shard (up to 4 x 512 = 2048 TCP slots) with
/// FlowSteerConfig.hardwareTrust() and ArpPropagationBus.
///
/// The same unikernel binary serves 1-queue SLIRP, 2-queue MQ, and 4-queue MQ
/// with zero nicLock, zero SPSC frame copies, and zero SocketTableT locks on
/// the Java 25 FFM path. Shard 0 also registers with the POSIX socket bridge
/// for boot-time selftest and fallback until NetKraftFfm.activate() parks the
/// POSIX pump.
module springnk.runtime;

import core.atomic : atomicLoad, atomicStore, MemoryOrder;
import netkraft.ffm.abi : FfmShardOpsT, ipv4ToBe;
import netkraft.meta.config : SocketLimits;
import netkraft.net.flow_steer : FlowSteerConfig;
import netkraft.net.ipv4.arp : buildArpRequest;
import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.plat.unikraft.alloc : UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : bindUnikraftNetdev, NetdevQueueT, NetdevShim, UkNetdevInfo, UkNetdevOps;
import netkraft.plat.unikraft.ring : DEFAULT_RING_CAPACITY;
import netkraft.posix.shard : ArpPropagationBus, SocketShardT;
import netkraft.posix.socket : flushPosixTxHold, hasPosixTxHold, TxOffloadMark;

@safe @nogc nothrow:

private enum ushort MAX_SHARDS = 4;
private enum SocketLimits SpringShardLimits = SocketLimits(16, 512, 512, 4096, 4096, 512);
alias FfmOps = FfmShardOpsT!SpringShardLimits;

extern (C) void netkraft_spring_einfo_ipv4(ubyte* ip, ubyte* mask, ubyte* gw);
extern (C) int netkraft_posix_selftest();
extern (C) void netkraft_posix_lock();
extern (C) void netkraft_posix_unlock();
extern (C) void* netkraft_posix_wake_acquire(int fd);
extern (C) void netkraft_posix_wake_commit(void* handle, int evset, int evclr);
extern (C) void netkraft_uk_sched_yield() @nogc nothrow;
private extern (C) int printf(const char*, ...);

private struct RxCtx
{
    int shard;
    ulong nowMs;
    int work;
}

private struct WakeItem
{
    void* handle;
    int evset;
    int evclr;
}

private __gshared NetdevShim device = void;
private __gshared NetdevQueueT!DEFAULT_RING_CAPACITY[MAX_SHARDS] queues = void;
private __gshared PlatformClock clock;
private __gshared SocketShardT!SpringShardLimits[MAX_SHARDS] shards = void;
private __gshared ArpPropagationBus arpBus = void;
private __gshared WakeItem[FfmOps.FD_STRIDE] wakeBatch;
private __gshared size_t wakeCount;
private __gshared uint localIpBe;
private __gshared ushort activeShards = 1;

private shared uint shardsReady = 0;
private __gshared int[MAX_SHARDS] listenFds = [-1, -1, -1, -1];
private __gshared ubyte[4] listenIp;
private __gshared ushort listenPort;

private int shardOfFd(int fd) @trusted @nogc nothrow
{
    if (fd < 0)
        return -1;
    immutable int s = fd / FfmOps.FD_STRIDE;
    return (s >= 0 && s < cast(int) activeShards) ? s : -1;
}

extern (C) int netkraft_spring_init() @trusted
{
    UkNetdevOps ops;
    if (!bindUnikraftNetdev(0, ops))
        return -1;
    clock = PlatformClock.createDefault();
    device.setDriver(ops, UkAllocator.createDefault(), clock);

    ushort nq = 1;
    if (ops.infoGetFn !is null)
    {
        UkNetdevInfo info;
        if (ops.infoGetFn(ops.devHandle, &info) >= 0)
        {
            ushort maxQ = info.maxRxQueues < info.maxTxQueues
                ? info.maxRxQueues : info.maxTxQueues;
            if (maxQ > MAX_SHARDS)
                maxQ = MAX_SHARDS;
            if (maxQ >= 1)
                nq = maxQ;
        }
    }
    activeShards = nq;

    if (!device.init(64, 64, activeShards, activeShards) || !device.start())
    {
        printf("NETKRAFT SPRING-FFM ERR: device.init(%u,%u) or start() failed (rx=%u tx=%u)\n",
               cast(uint) activeShards, cast(uint) activeShards,
               cast(uint) device.rxQueues(), cast(uint) device.txQueues());
        return -2;
    }
    for (ushort q = 0; q < activeShards; q++)
    {
        if (!device.bindQueue(q, queues[q]))
            return -2;
    }

    ubyte[4] guestIp, netmask, gw;
    netkraft_spring_einfo_ipv4(guestIp.ptr, netmask.ptr, gw.ptr);
    localIpBe = ipv4ToBe(guestIp);

    Ipv4Config cfg;
    cfg.localIp = guestIp;
    cfg.netmask = netmask;
    cfg.gateway = gw;
    cfg.localMac = device.macAddress();
    cfg.mtu = device.mtu();
    cfg.txChecksumOffload = queues[0].supportsChecksumOffload();
    cfg.txSegmentOffload = queues[0].supportsSegmentOffload();

    arpBus.init(activeShards);
    immutable FlowSteerConfig steerCfg = FlowSteerConfig.hardwareTrust();
    for (ushort s = 0; s < activeShards; s++)
    {
        if (!shards[s].init(s, activeShards, cfg, steerCfg))
            return -3;
        shards[s].attachArpBus(&arpBus);
        listenFds[s] = -1;
    }

    shards[0].setWakeCallback(&collectWakeCb, null);
    if (!shards[0].registerWithBridge(&glueFlush))
        return -4;

    ubyte[6] mac = device.macAddress();
    size_t arpLen;
    if (buildArpRequest(guestIp, mac, gw, shards[0].txBuf[], arpLen))
        flushInit(arpLen);

    if (netkraft_posix_selftest() != 0)
        return -5;
    if (queues[0].txPending() > 0)
        queues[0].flushAllTx();

    printf("NETKRAFT SPRING-FFM: initialized %u hardware queue(s) (rx=%u tx=%u csum=%d gso=%d)\n",
           cast(uint) activeShards, cast(uint) device.rxQueues(), cast(uint) device.txQueues(),
           cfg.txChecksumOffload ? 1 : 0, cfg.txSegmentOffload ? 1 : 0);
    return 0;
}

extern (C) int netkraft_spring_poll() @trusted
{
    RxCtx rxCtx;
    rxCtx.shard = 0;
    rxCtx.work = 0;
    wakeCount = 0;

    netkraft_posix_lock();
    rxCtx.nowMs = clock.monotonicMs();
    bool skipToUnlock = false;

    if (shards[0].txHoldLen > 0)
    {
        queues[0].flushAllTx();
        if (!shards[0].retryHeldTx(queues[0]))
        {
            shards[0].deliverReadiness();
            rxCtx.work = 1;
            skipToUnlock = true;
        }
        else
        {
            rxCtx.work = 1;
        }
    }

    if (!skipToUnlock)
    {
        size_t len;
        ulong tsNs;
        bool hwCsumValid;
        while (shards[0].txHoldLen == 0
                && queues[0].recvPacketChecked(shards[0].rxBuf[], len, tsNs, hwCsumValid))
        {
            rxCtx.work = 1;
            immutable ulong pktMs = tsNs / 1_000_000UL;
            if (pktMs > rxCtx.nowMs) rxCtx.nowMs = pktMs;
            immutable size_t txLen = shards[0].ingest(shards[0].rxBuf[0 .. len],
                    rxCtx.nowMs, shards[0].txBuf[], hwCsumValid);
            if (txLen > 0 && !shards[0].stageTxOrHold(queues[0], txLen))
                break;
        }
        if (shards[0].txHoldLen == 0)
            queues[0].pollRxDirect(&rxDirectSink, &rxCtx, 32);

        shards[0].tickShardTimers(queues[0], rxCtx.nowMs);
        if (hasPosixTxHold(0))
        {
            rxCtx.work = 1;
            flushPosixTxHold(0);
        }
        if (queues[0].txPending() > 0)
        {
            rxCtx.work = 1;
            queues[0].flushAllTx();
        }
        if (shards[0].deliverReadiness() > 0)
            rxCtx.work = 1;
    }

    immutable size_t pendingWakes = wakeCount;
    netkraft_posix_unlock();

    for (size_t i = 0; i < pendingWakes; i++)
        netkraft_posix_wake_commit(wakeBatch[i].handle, wakeBatch[i].evset, wakeBatch[i].evclr);

    return rxCtx.work;
}

private void collectWakeCb(int shardId, int fd, int evset, int evclr, void* ctx) @trusted @nogc nothrow
{
    if (wakeCount >= wakeBatch.length) return;
    void* handle = netkraft_posix_wake_acquire(fd);
    if (handle !is null)
    {
        wakeBatch[wakeCount] = WakeItem(handle, evset, evclr);
        wakeCount++;
    }
}

private bool rxDirectSink(void* ctx, const(ubyte)[] frame, ulong tsNs, bool hwCsumValid) @trusted
{
    auto rx = cast(RxCtx*) ctx;
    immutable int s = rx.shard;
    rx.work = 1;
    immutable ulong pktMs = tsNs / 1_000_000UL;
    if (pktMs > rx.nowMs) rx.nowMs = pktMs;
    immutable size_t txLen = shards[s].ingest(frame, rx.nowMs, shards[s].txBuf[], hwCsumValid);
    if (txLen > 0 && !shards[s].stageTxOrHold(queues[s], txLen))
        return false;
    return true;
}

private bool flushInit(size_t txLen) @trusted
{
    if (txLen == 0) return true;
    return queues[0].stageTxBatched(shards[0].txBuf[0 .. txLen], shards[0].table.takeTxChecksumSeed())
        && queues[0].flushAllTx() >= 1;
}

private int glueFlush(const ubyte* data, size_t len) @trusted
{
    immutable TxOffloadMark mark = shards[0].table.takeTxOffload();
    immutable bool staged = mark.gsoTcp4
        ? queues[0].stageTxGso(data[0 .. len], mark.seed, mark.gsoSize)
        : queues[0].stageTxBatched(data[0 .. len], mark.seed);
    if (!staged) return 0;
    queues[0].flushAllTx();
    return 1;
}

extern (C) long netkraft_ffm_ping(long a, long b) @trusted @nogc nothrow { return a + b; }

extern (C) long netkraft_ffm_sum_bytes(const(ubyte)* data, size_t len) @trusted @nogc nothrow
{
    long total = 0;
    for (size_t i = 0; i < len; i++)
        total += data[i];
    return total;
}

extern (C) long netkraft_ffm_clock_ms() @trusted @nogc nothrow { return cast(long) clock.monotonicMs(); }
extern (C) uint netkraft_ffm_local_ip() @trusted @nogc nothrow { return localIpBe; }
extern (C) int netkraft_ffm_shard_count() @trusted @nogc nothrow { return cast(int) activeShards; }
extern (C) int netkraft_ffm_fd_stride() @trusted @nogc nothrow { return FfmOps.FD_STRIDE; }

extern (C) int netkraft_ffm_shard_listen_fd(int shard) @trusted @nogc nothrow
{
    return (shard >= 0 && shard < cast(int) activeShards) ? listenFds[shard] : -1;
}

extern (C) int netkraft_ffm_socket_tcp() @trusted @nogc nothrow
{
    return FfmOps.socketTcp(shards[0]);
}

extern (C) int netkraft_ffm_bind(int fd, uint ipBe, int port) @trusted @nogc nothrow
{
    immutable int s = shardOfFd(fd);
    if (s < 0 || port < 0 || port > 65535) return -22;
    listenIp = [
        cast(ubyte)(ipBe >> 24),
        cast(ubyte)(ipBe >> 16),
        cast(ubyte)(ipBe >> 8),
        cast(ubyte) ipBe,
    ];
    listenPort = cast(ushort) port;
    return FfmOps.bind(shards[s], fd, ipBe, port);
}

extern (C) int netkraft_ffm_listen(int fd, int backlog) @trusted @nogc nothrow
{
    immutable int s0 = shardOfFd(fd);
    if (s0 != 0) return -22;
    immutable int rc0 = FfmOps.listen(shards[0], fd, backlog);
    if (rc0 != 0) return rc0;
    listenFds[0] = fd;

    for (int s = 1; s < cast(int) activeShards; s++)
    {
        immutable int lfd = FfmOps.socketTcp(shards[s]);
        if (lfd < 0) return lfd;
        immutable int brc = FfmOps.bind(shards[s], lfd, ipv4ToBe(listenIp), cast(int) listenPort);
        if (brc != 0) return brc;
        immutable int lrc = FfmOps.listen(shards[s], lfd, backlog);
        if (lrc != 0) return lrc;
        listenFds[s] = lfd;
    }
    atomicStore!(MemoryOrder.rel)(shardsReady, 1u);
    return 0;
}

extern (C) int netkraft_ffm_accept(int fd, uint* ip, int* port) @trusted @nogc nothrow
{
    immutable int s = shardOfFd(fd);
    if (s < 0) return -22;
    return FfmOps.accept(shards[s], fd, ip, port);
}

extern (C) long netkraft_ffm_recv(int fd, ubyte* buf, size_t len) @trusted @nogc nothrow
{
    immutable int s = shardOfFd(fd);
    if (s < 0) return -22;
    return FfmOps.recv(shards[s], fd, buf, len);
}

extern (C) long netkraft_ffm_send(int fd, const(ubyte)* data, size_t len, int flushNow) @trusted @nogc nothrow
{
    immutable int s = shardOfFd(fd);
    if (s < 0) return -22;
    // Always flush this shard's own hardware queue so flushTx() stays queue-local.
    return FfmOps.send(shards[s], queues[s], fd, data, len, clock.monotonicMs(), 1);
}

extern (C) int netkraft_ffm_close(int fd) @trusted @nogc nothrow
{
    immutable int s = shardOfFd(fd);
    if (s < 0) return -22;
    return FfmOps.close(shards[s], queues[s], fd, clock.monotonicMs());
}

extern (C) int netkraft_ffm_ready(int fd) @trusted @nogc nothrow
{
    immutable int s = shardOfFd(fd);
    if (s < 0) return 0;
    return FfmOps.ready(shards[s], fd);
}

extern (C) int netkraft_ffm_flush_tx() @trusted @nogc nothrow
{
    // Queue-local flushes happen in netkraft_ffm_send() and poll_events_shard().
    return 0;
}

extern (C) int netkraft_ffm_poll_events_shard(int shard, int* outPairs, int maxEvents) @trusted @nogc nothrow
{
    if (shard < 0 || shard >= cast(int) activeShards)
        return 0;
    if (shard > 0 && atomicLoad!(MemoryOrder.acq)(shardsReady) == 0u)
        return 0;

    if (activeShards > 1)
        shards[shard].syncArpUpdates();

    RxCtx rxCtx;
    rxCtx.shard = shard;
    rxCtx.work = 0;
    rxCtx.nowMs = clock.monotonicMs();

    if (shards[shard].txHoldLen > 0)
    {
        queues[shard].flushAllTx();
        shards[shard].retryHeldTx(queues[shard]);
    }
    if (shards[shard].txHoldLen == 0)
    {
        size_t len;
        ulong tsNs;
        bool hwCsumValid;
        while (shards[shard].txHoldLen == 0
                && queues[shard].recvPacketChecked(shards[shard].rxBuf[], len, tsNs, hwCsumValid))
        {
            immutable ulong pktMs = tsNs / 1_000_000UL;
            if (pktMs > rxCtx.nowMs) rxCtx.nowMs = pktMs;
            immutable size_t txLen = shards[shard].ingest(shards[shard].rxBuf[0 .. len],
                    rxCtx.nowMs, shards[shard].txBuf[], hwCsumValid);
            if (txLen > 0 && !shards[shard].stageTxOrHold(queues[shard], txLen))
                break;
        }
        if (shards[shard].txHoldLen == 0)
            queues[shard].pollRxDirect(&rxDirectSink, &rxCtx, 64);
    }

    shards[shard].tickShardTimers(queues[shard], rxCtx.nowMs);
    if (queues[shard].txPending() > 0)
        queues[shard].flushAllTx();

    return FfmOps.drainWakeEvents(shards[shard], outPairs, maxEvents);
}

extern (C) int netkraft_ffm_poll_events(int* outPairs, int maxEvents) @trusted @nogc nothrow
{
    return netkraft_ffm_poll_events_shard(0, outPairs, maxEvents);
}

extern (C) int netkraft_ffm_idle_yield() @trusted @nogc nothrow
{
    netkraft_uk_sched_yield();
    return 0;
}
