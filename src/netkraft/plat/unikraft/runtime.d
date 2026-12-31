/// Compile-time specialized built-in NetKraft runtime for Unikraft guests.
///
/// Compiled only when CONFIG_LIBNETKRAFT_AUTO_RUNTIME=y (ticket 03edfa3058).
/// All feature axes (limits, inline epoll vs multi-shard FFM MQ, IPv6, GCP
/// static ARP, driver ring size, deferred TX flush, selftest, diagnostics)
/// resolve at compile time so unused paths cost zero bytes and zero cycles.
module netkraft.plat.unikraft.runtime;

version (Unikraft):
version (NETKRAFT_AUTO_RUNTIME):

@safe @nogc nothrow:

extern (C) void netkraft_runtime_einfo_ipv4(ubyte* ip, ubyte* mask, ubyte* gw, ubyte* peer);
extern (C) int netkraft_posix_selftest();
extern (C) void netkraft_posix_lock();
extern (C) void netkraft_posix_unlock();
extern (C) void* netkraft_posix_wake_acquire(int fd);
extern (C) void netkraft_posix_wake_commit(void* handle, int evset, int evclr);

version (NETKRAFT_MODE_FFM_MQ)
{
    import core.atomic : atomicLoad, atomicStore, cas, MemoryOrder;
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

    private enum ushort MAX_SHARDS = 4;
    private enum SocketLimits FfmShardLimits = SocketLimits(16, 512, 512, 4096, 4096, 512);
    alias FfmOps = FfmShardOpsT!FfmShardLimits;

    extern (C) int netkraft_ffm_is_active();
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
    private __gshared SocketShardT!FfmShardLimits[MAX_SHARDS] shards = void;
    private __gshared ArpPropagationBus arpBus = void;
    private __gshared WakeItem[FfmOps.FD_STRIDE] wakeBatch;
    private __gshared size_t wakeCount;
    private shared uint ffmPollBusy = 0;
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

    extern (C) int netkraft_runtime_init() @trusted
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

        version (NETKRAFT_DRIVER_RING_SIZE)
            enum ushort RING_DESC = 0;
        else
            enum ushort RING_DESC = 64;

        if (!device.init(RING_DESC, RING_DESC, activeShards, activeShards) || !device.start())
        {
            printf("NETKRAFT FFM ERR: device.init(%u,%u) or start() failed (rx=%u tx=%u)\n",
                   cast(uint) activeShards, cast(uint) activeShards,
                   cast(uint) device.rxQueues(), cast(uint) device.txQueues());
            return -2;
        }
        for (ushort q = 0; q < activeShards; q++)
        {
            if (!device.bindQueue(q, queues[q]))
                return -2;
        }

        ubyte[4] guestIp, netmask, gw, peerIp;
        netkraft_runtime_einfo_ipv4(guestIp.ptr, netmask.ptr, gw.ptr, peerIp.ptr);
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
        if (!shards[0].registerWithBridge(&glueFlush, cfg.txSegmentOffload))
            return -4;

        ubyte[6] mac = device.macAddress();
        size_t arpLen;
        if (buildArpRequest(guestIp, mac, gw, shards[0].txBuf[], arpLen))
            flushInit(arpLen);

        version (NETKRAFT_SELFTEST)
        {
            if (netkraft_posix_selftest() != 0)
                return -5;
        }
        if (queues[0].txPending() > 0)
            queues[0].flushAllTx();

        printf("NETKRAFT FFM: initialized %u hardware queue(s) (rx=%u tx=%u csum=%d gso=%d)\n",
               cast(uint) activeShards, cast(uint) device.rxQueues(), cast(uint) device.txQueues(),
               cfg.txChecksumOffload ? 1 : 0, cfg.txSegmentOffload ? 1 : 0);
        return 0;
    }

    extern (C) int netkraft_runtime_poll() @trusted
    {
        if (!cas(&ffmPollBusy, 0u, 1u))
            return 0;
        scope (exit)
            atomicStore!(MemoryOrder.rel)(ffmPollBusy, 0u);

        RxCtx rxCtx;
        rxCtx.shard = 0;
        rxCtx.work = 0;

        netkraft_posix_lock();
        if (netkraft_ffm_is_active())
        {
            netkraft_posix_unlock();
            return 0;
        }
        wakeCount = 0;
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
        if (atomicLoad!(MemoryOrder.acq)(shardsReady) != 0u)
            return -16; // -EBUSY: secondary shards are already active
        immutable int s0 = shardOfFd(fd);
        if (s0 != 0) return -22;
        immutable int rc0 = FfmOps.listen(shards[0], fd, backlog);
        if (rc0 != 0) return rc0;
        listenFds[0] = fd;

        for (int s = 1; s < cast(int) activeShards; s++)
        {
            immutable int lfd = FfmOps.socketTcp(shards[s]);
            if (lfd < 0)
            {
                for (int j = 1; j < s; j++)
                {
                    if (listenFds[j] >= 0)
                    {
                        FfmOps.close(shards[j], queues[j], listenFds[j], clock.monotonicMs());
                        listenFds[j] = -1;
                    }
                }
                listenFds[0] = -1;
                return lfd;
            }
            immutable int brc = FfmOps.bind(shards[s], lfd, ipv4ToBe(listenIp), cast(int) listenPort);
            if (brc != 0)
            {
                FfmOps.close(shards[s], queues[s], lfd, clock.monotonicMs());
                for (int j = 1; j < s; j++)
                {
                    if (listenFds[j] >= 0)
                    {
                        FfmOps.close(shards[j], queues[j], listenFds[j], clock.monotonicMs());
                        listenFds[j] = -1;
                    }
                }
                listenFds[0] = -1;
                return brc;
            }
            immutable int lrc = FfmOps.listen(shards[s], lfd, backlog);
            if (lrc != 0)
            {
                FfmOps.close(shards[s], queues[s], lfd, clock.monotonicMs());
                for (int j = 1; j < s; j++)
                {
                    if (listenFds[j] >= 0)
                    {
                        FfmOps.close(shards[j], queues[j], listenFds[j], clock.monotonicMs());
                        listenFds[j] = -1;
                    }
                }
                listenFds[0] = -1;
                return lrc;
            }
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
        return FfmOps.send(shards[s], queues[s], fd, data, len, clock.monotonicMs(), flushNow);
    }

    extern (C) int netkraft_ffm_shutdown_wr(int fd) @trusted @nogc nothrow
    {
        immutable int s = shardOfFd(fd);
        if (s < 0) return -22;
        return FfmOps.shutdownWr(shards[s], queues[s], fd, clock.monotonicMs());
    }

    extern (C) int netkraft_ffm_flush_tx_shard(int shard) @trusted @nogc nothrow
    {
        if (shard < 0 || shard >= cast(int) activeShards) return -22;
        if (shards[shard].txHoldLen > 0)
        {
            queues[shard].flushAllTx();
            shards[shard].retryHeldTx(queues[shard]);
        }
        return cast(int) queues[shard].flushAllTx();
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
}
else
{
    import netkraft.meta.config : AppLimits;
    import netkraft.net.ipv4.arp : buildArpRequest;
    import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
    import netkraft.net.tcp.endpoint : TcpEndpointT;
    import netkraft.net.udp.endpoint : UdpEndpointT;
    import netkraft.plat.unikraft.alloc : UkAllocator;
    import netkraft.plat.unikraft.clock : PlatformClock;
    import netkraft.plat.unikraft.netdev : bindUnikraftNetdev, NetdevShim, UkNetdevOps;
    import netkraft.posix.socket;

    version (NETKRAFT_IPV6)
    {
        import netkraft.net.ipv6.dispatch : Ipv6Config, Ipv6Stack;
        import netkraft.net.ipv6.ndp : buildNdpNsFrame;
    }

    extern (C) void netkraft_posix_wake(int fd, int evset, int evclr);
    extern (C) int netkraft_posix_set_poll_hook(int shard, void function(int, void*) fn, void* ctx);

    private enum int WAKE_POLLIN = 0x141;
    private enum int WAKE_POLLOUT = 0x304;
    private enum int WAKE_POLLERR = 0x008;

    private __gshared NetdevShim device;
    private __gshared PlatformClock clock;
    private __gshared Ipv4Stack stack;
    version (NETKRAFT_IPV6)
        private __gshared Ipv6Stack stack6;
    private __gshared UdpEndpointT!AppLimits udp;
    private __gshared TcpEndpointT!AppLimits tcp;
    private __gshared SocketTableT!AppLimits table;
    private __gshared ubyte[2048] rxBuffer;
    private __gshared ubyte[2048] txBuffer;

    version (NETKRAFT_IPV6)
    {
        private immutable ubyte[16] GUEST_IP6 = [
            0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15
        ];
        private immutable ubyte[16] GW_IP6 = [
            0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
        ];
    }

    private struct InlineWakeItem
    {
        void* handle;
        int evset;
        int evclr;
    }

    private __gshared int[table.NDESCRIPTORS] published;
    private __gshared ulong[table.NDESCRIPTORS] lastPulse;
    private __gshared int[table.NDESCRIPTORS] activeFds;
    private __gshared int[table.NDESCRIPTORS] activePos;
    private __gshared int activeCount;
    private __gshared ulong lastRearmMs;
    private __gshared bool deferTxFlush = false;

    version (NETKRAFT_DIAG)
    {
        private __gshared ulong diagRounds, diagRx, diagTicks, diagFlush, diagFlushZero;
        private __gshared ulong diagStageFail, diagIoError, diagWinStart;
        private __gshared ulong diagLastRound, diagRoundGapMax, diagTxPendMax;

        private void diagWindow(ulong nowMs) @trusted
        {
            import core.stdc.stdio : printf;

            if (diagWinStart == 0)
            {
                diagWinStart = nowMs;
                return;
            }
            if (nowMs < diagWinStart || nowMs - diagWinStart < 2000)
                return;
            printf("NETKRAFT DIAG t=%lu rounds=%lu rx=%lu tick=%lu flush=%lu fzero=%lu stage=%lu ioerr=%lu gapmax=%lu tpendmax=%lu\n",
                   nowMs, diagRounds, diagRx, diagTicks, diagFlush,
                   diagFlushZero, diagStageFail, diagIoError, diagRoundGapMax, diagTxPendMax);
            diagRounds = 0;
            diagRx = 0;
            diagTicks = 0;
            diagFlush = 0;
            diagFlushZero = 0;
            diagStageFail = 0;
            diagIoError = 0;
            diagRoundGapMax = 0;
            diagTxPendMax = 0;
            diagWinStart = nowMs;
        }
    }

    extern (C) int netkraft_runtime_init() @trusted
    {
        UkNetdevOps ops;
        if (!bindUnikraftNetdev(0, ops))
            return -1;
        clock = PlatformClock.createDefault();
        device.setDriver(ops, UkAllocator.createDefault(), clock);

        version (NETKRAFT_DRIVER_RING_SIZE)
            immutable bool okDev = device.init(0, 0) && device.start();
        else
            immutable bool okDev = device.init() && device.start();
        if (!okDev)
            return -2;

        ubyte[4] guestIp, netmask, gw, peerIp;
        netkraft_runtime_einfo_ipv4(guestIp.ptr, netmask.ptr, gw.ptr, peerIp.ptr);

        Ipv4Config cfg;
        cfg.localIp = guestIp;
        cfg.netmask = netmask;
        cfg.gateway = gw;
        cfg.localMac = device.macAddress();
        cfg.mtu = device.mtu();
        cfg.txChecksumOffload = device.supportsChecksumOffload();
        cfg.txSegmentOffload = device.supportsSegmentOffload();
        if (!stack.init(cfg))
            return -3;

        version (NETKRAFT_ARP_GCP_STATIC)
        {
            ubyte[6] gwMac = [
                0x42, 0x01, gw[0], gw[1], gw[2], gw[3]
            ];
            immutable ulong nowMs = clock.monotonicMs();
            stack.arp.update(gw, gwMac, nowMs);
            stack.arp.update(peerIp, gwMac, nowMs);
        }

        version (NETKRAFT_IPV6)
        {
            Ipv6Config cfg6;
            cfg6.localIp = GUEST_IP6;
            cfg6.prefixLen = 64;
            cfg6.gateway = GW_IP6;
            cfg6.localMac = device.macAddress();
            cfg6.mtu = device.mtu();
            cfg6.skipDad = true;
            if (!stack6.init(cfg6, clock.monotonicMs()))
                return -7;
        }

        if (!table.link(&stack, &udp, &tcp))
            return -4;

        version (NETKRAFT_IPV6)
        {
            if (!table.linkV6(&stack6))
                return -8;
        }

        registerPosixTable!AppLimits(&table, &glueFlush);

        ubyte[6] mac = device.macAddress();
        version (NETKRAFT_ARP_GCP_STATIC)
        {
        }
        else
        {
            size_t arpLen;
            if (buildArpRequest(guestIp, mac, gw, txBuffer[], arpLen))
                flush(arpLen);
        }

        version (NETKRAFT_IPV6)
        {
            ubyte[6] zeroMac;
            ubyte[6] dummyMac;
            bool needNs;
            ubyte[16] guestIp6 = GUEST_IP6;
            ubyte[16] gwIp6 = GW_IP6;
            stack6.ndp.resolveForTx(gwIp6, clock.monotonicMs(), dummyMac, needNs);
            size_t nsLen = buildNdpNsFrame(mac, guestIp6, gwIp6, false, false, zeroMac, txBuffer[]);
            if (nsLen > 0)
                flush(nsLen);
            ubyte[16] llIp6 = [
                0xFE, 0x80, 0, 0, 0, 0, 0, 0,
                cast(ubyte)(mac[0] ^ 0x02), mac[1], mac[2], 0xFF,
                0xFE, mac[3], mac[4], mac[5]
            ];
            size_t nsLlLen = buildNdpNsFrame(mac, llIp6, gwIp6, false, false, zeroMac, txBuffer[]);
            if (nsLlLen > 0)
                flush(nsLlLen);
        }

        version (NETKRAFT_SELFTEST)
        {
            if (netkraft_posix_selftest() != 0)
                return -5;
        }

        if (netkraft_posix_set_poll_hook(0, &nk_inline_poll, null) != 0)
            return -6;

        version (NETKRAFT_DEFER_TX_FLUSH)
            deferTxFlush = true;
        else
            deferTxFlush = false;
        device.setDeferTxFlush(deferTxFlush);

        return 0;
    }

    extern (C) void netkraft_runtime_set_defer_tx_flush(int enable) @trusted
    {
        deferTxFlush = (enable != 0);
        device.setDeferTxFlush(deferTxFlush);
    }

    private void activeAdd(int fd) @trusted
    {
        if (activePos[fd] == 0)
        {
            activeFds[activeCount] = fd;
            activeCount++;
            activePos[fd] = activeCount;
        }
    }

    private void activeRemove(int fd) @trusted
    {
        int pos = activePos[fd];
        if (pos == 0)
            return;
        int idx = pos - 1;
        activeCount--;
        if (idx < activeCount)
        {
            int moved = activeFds[activeCount];
            activeFds[idx] = moved;
            activePos[moved] = pos;
        }
        activePos[fd] = 0;
    }

    extern (C) int netkraft_runtime_poll() @trusted
    {
        version (NETKRAFT_DIAG)
        {
            diagRounds++;
            immutable ulong diagEntryMs = clock.monotonicMs();
            if (diagLastRound != 0 && diagEntryMs > diagLastRound)
            {
                immutable ulong gap = diagEntryMs - diagLastRound;
                if (gap > diagRoundGapMax)
                    diagRoundGapMax = gap;
            }
            diagLastRound = diagEntryMs;
        }

        int work = 0;
        netkraft_posix_lock();
        if (device.txPending() > 0)
        {
            version (NETKRAFT_DIAG)
            {
                if (device.txPending() > diagTxPendMax)
                    diagTxPendMax = device.txPending();
            }
            immutable size_t n = device.flushAllTx();
            if (n > 0)
                work = 1;
            version (NETKRAFT_DIAG)
            {
                if (n > 0) diagFlush++;
                else diagFlushZero++;
            }
        }
        if (hasPosixTxHold(0))
        {
            flushPosixTxHold(0);
            work = 1;
        }
        device.pollRx();
        if (device.hasIoError())
        {
            version (NETKRAFT_DIAG)
                diagIoError++;
            netkraft_posix_unlock();
            return -5;
        }

        size_t len;
        ulong tsNs;
        bool hwCsumValid;
        ulong nowMs = clock.monotonicMs();
        while (device.recvPacketChecked(rxBuffer[], len, tsNs, hwCsumValid))
        {
            work = 1;
            version (NETKRAFT_DIAG)
                diagRx++;
            immutable ulong pktMs = tsNs / 1_000_000;
            if (pktMs > nowMs)
                nowMs = pktMs;
            size_t txLen = table.ingest(rxBuffer[0 .. len], nowMs, txBuffer[], hwCsumValid);
            if (!stageOut(txLen))
            {
                version (NETKRAFT_DIAG)
                    diagStageFail++;
                break;
            }
        }

        if (device.txPending() > 0)
        {
            version (NETKRAFT_DIAG)
            {
                if (device.txPending() > diagTxPendMax)
                    diagTxPendMax = device.txPending();
            }
            immutable size_t n = device.flushAllTx();
            if (n > 0)
                work = 1;
            version (NETKRAFT_DIAG)
            {
                if (n > 0) diagFlush++;
                else diagFlushZero++;
            }
        }
        if (hasPosixTxHold(0))
        {
            flushPosixTxHold(0);
            work = 1;
        }

        while (table.tickTimers(nowMs, txBuffer[], len) > 0)
        {
            work = 1;
            version (NETKRAFT_DIAG)
                diagTicks++;
            if (!stageOut(len))
            {
                version (NETKRAFT_DIAG)
                    diagStageFail++;
                break;
            }
        }

        if (device.txPending() > 0)
        {
            version (NETKRAFT_DIAG)
            {
                if (device.txPending() > diagTxPendMax)
                    diagTxPendMax = device.txPending();
            }
            immutable size_t n = device.flushAllTx();
            if (n > 0)
                work = 1;
            version (NETKRAFT_DIAG)
            {
                if (n > 0) diagFlush++;
                else diagFlushZero++;
            }
        }

        if (hasPosixTxHold(0))
        {
            flushPosixTxHold(0);
            work = 1;
        }

        InlineWakeItem[64] localWakes;
        size_t localN = 0;
        ulong[(table.NDESCRIPTORS + 63) / 64] seen;

        if (table.anyWakeEvents())
        {
            size_t cursor = 0;
            for (;;)
            {
                int fd = table.nextWakeEvent(cursor);
                if (fd < 0)
                    break;
                if (fd >= cast(int) table.NDESCRIPTORS)
                {
                    table.clearWakeEvent(fd);
                    continue;
                }
                int cur = wakeEvents(table.ready(fd));
                int prev = published[fd];
                bool dipTx, dipRx;
                // Only peek/clear when we have room to enqueue a commit.
                if (localN >= localWakes.length)
                    break;
                table.clearWakeEvent(fd);
                table.takeWakeDip(fd, dipTx, dipRx);
                seen[fd >> 6] |= 1UL << (fd & 63);
                bool force = dipTx || dipRx;
                if (!force && cur == prev)
                    continue;
                lastPulse[fd] = nowMs;
                published[fd] = cur;
                if (cur != 0)
                    activeAdd(fd);
                else
                    activeRemove(fd);
                int evclr = prev & ~cur;
                int evset = cur;
                if (evset != 0 || evclr != 0)
                {
                    void* handle = netkraft_posix_wake_acquire(fd);
                    if (handle !is null)
                    {
                        localWakes[localN] = InlineWakeItem(handle, evset, evclr);
                        localN++;
                    }
                }
            }
        }

        bool doRearm = (activeCount > 0 && nowMs - lastRearmMs >= 10);
        if (doRearm)
        {
            bool finishedRearm = true;
            for (int i = activeCount - 1; i >= 0; i--)
            {
                int fd = activeFds[i];
                if (fd < 0 || fd >= cast(int) table.NDESCRIPTORS)
                    continue;
                if ((seen[fd >> 6] & (1UL << (fd & 63))) != 0)
                    continue;
                int cur = wakeEvents(table.ready(fd));
                int prev = published[fd];
                if (cur != prev || (cur != 0 && nowMs - lastPulse[fd] >= 10))
                {
                    if (localN >= localWakes.length)
                    {
                        finishedRearm = false;
                        break;
                    }
                    lastPulse[fd] = nowMs;
                    published[fd] = cur;
                    if (cur != 0)
                        activeAdd(fd);
                    else
                        activeRemove(fd);
                    int evclr = prev & ~cur;
                    int evset = cur;
                    if (evset != 0 || evclr != 0)
                    {
                        void* handle = netkraft_posix_wake_acquire(fd);
                        if (handle !is null)
                        {
                            localWakes[localN] = InlineWakeItem(handle, evset, evclr);
                            localN++;
                        }
                    }
                }
            }
            if (finishedRearm)
                lastRearmMs = nowMs;
        }
        netkraft_posix_unlock();

        for (size_t i = 0; i < localN; i++)
            netkraft_posix_wake_commit(localWakes[i].handle, localWakes[i].evset, localWakes[i].evclr);
        if (localN > 0)
            work = 1;

        version (NETKRAFT_DIAG)
            diagWindow(nowMs);
        return work;
    }

    extern (C) void nk_inline_poll(int shard, void* ctx)
    {
        netkraft_runtime_poll();
    }

    private int wakeEvents(ubyte ready) @safe @nogc nothrow pure
    {
        int ev;
        if (ready & READY_READABLE)
            ev |= WAKE_POLLIN;
        if (ready & READY_WRITABLE)
            ev |= WAKE_POLLOUT;
        if (ready & READY_ERROR)
            ev |= WAKE_POLLERR;
        return ev;
    }

    private bool stageOut(size_t txLen) @trusted
    {
        if (txLen == 0)
            return true;
        return device.stageTxBatched(txBuffer[0 .. txLen], table.takeTxChecksumSeed());
    }

    private bool flush(size_t txLen) @trusted
    {
        if (txLen == 0)
            return true;
        return device.stageTxBatched(txBuffer[0 .. txLen],
                table.takeTxChecksumSeed()) && device.flushAllTx() >= 1;
    }

    private int glueFlush(const ubyte* data, size_t len) @trusted
    {
        if (!device.stageTxBatched(data[0 .. len], table.takeTxChecksumSeed()))
            return 0;
        if (deferTxFlush)
        {
            if (device.txPending() >= 16)
                device.flushAllTx();
        }
        else
        {
            device.flushAllTx();
        }
        return 1;
    }
}
