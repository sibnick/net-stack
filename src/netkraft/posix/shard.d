/// Per-queue socket shards and pinned-queue pump helpers.
///
/// Each SocketShardT owns a private IPv4 stack, UDP endpoint, TCP
/// endpoint, and SocketTableT with a disjoint descriptor range. One
/// pump drives each shard against one pinned queue without locks.
module netkraft.posix.shard;

import core.atomic : MemoryOrder, atomicLoad, atomicStore;
import netkraft.meta.config : CongestionAlgo, SocketLimits, TestLimits, defaultPolicy;
import netkraft.net.classify : PolicyState;
import netkraft.net.flow_steer : DEFAULT_FLOW_STEER_SEED, FlowSteerConfig,
    FlowSteerMode, FlowSteerResult, MAX_FLOW_SHARDS, classifyFlowFrameWithConfig;
import netkraft.net.ipv4.arp : ArpCache;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.ipv6.dispatch : Ipv6Config, Ipv6Stack;
import netkraft.net.ipv6.ndp : NdpCache;
import netkraft.net.tcp.endpoint : TcpEndpointT;
import netkraft.net.udp.endpoint : UdpEndpointT;
import netkraft.net.wire.headers : ARP_HTYPE_ETHER, ArpHeader, ETH_HLEN,
    ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, EthHeader, parseArpHeader, parseEthHeader;
import netkraft.net.wire.ipv6 : Ipv6Header, parseIpv6Header;
import netkraft.net.wire.slice : PacketSlice;
import netkraft.posix.socket;

@safe @nogc nothrow:

/// Unikraft ukfile poll wake bits mirrored from samples/nginx/runtime.d.
enum int WAKE_POLLIN = 0x141;
enum int WAKE_POLLOUT = 0x304;
enum int WAKE_POLLERR = 0x008;
enum int WAKE_POLLHUP = 0x010;

/// Computes POSIX event set and clear masks from a readiness transition.
void computeWakeDelta(ubyte prev, ubyte cur, out int evset, out int evclr) pure
{
    immutable ubyte rising = cur & cast(ubyte)~prev;
    immutable ubyte falling = prev & cast(ubyte)~cur;
    evset = 0;
    evclr = 0;
    if ((rising & READY_READABLE) != 0)
        evset |= WAKE_POLLIN;
    if ((rising & READY_WRITABLE) != 0)
        evset |= WAKE_POLLOUT;
    if ((rising & READY_ERROR) != 0)
        evset |= WAKE_POLLERR;
    if ((falling & READY_READABLE) != 0)
        evclr |= WAKE_POLLIN;
    if ((falling & READY_WRITABLE) != 0)
        evclr |= WAKE_POLLOUT;
    if ((falling & READY_ERROR) != 0)
        evclr |= WAKE_POLLERR;
}

/// Per-shard packet, timer, and wake counters.
struct ShardStats
{
    ulong rxFrames;
    ulong rxMissteered;
    ulong txFrames;
    ulong timerFirings;
    ulong wakeEvents;
}

/// Resolved IP-to-MAC mapping propagated across shards.
struct ArpUpdate
{
    ubyte[4] ipAddr;
    ubyte[6] macAddr;
    ulong updatedMs;
}

/// Lock-free single-producer single-consumer ring for cross-shard ARP updates.
struct ArpSpscRing(size_t Capacity = 16)
{
    static assert(Capacity >= 2 && (Capacity & (Capacity - 1)) == 0,
            "ArpSpscRing Capacity must be a power of two >= 2.");

    private enum size_t MASK = Capacity - 1;
    private ArpUpdate[Capacity] slots;
    align(64) private shared size_t head;
    align(64) private shared size_t tail;

    /// Resets head and tail cursors during single-thread initialization.
    void reset() @trusted @nogc nothrow
    {
        atomicStore!(MemoryOrder.raw)(head, 0);
        atomicStore!(MemoryOrder.raw)(tail, 0);
    }

    /// Pushes one ARP update from the producer shard. Returns false if full.
    bool push(const ref ArpUpdate upd) @trusted @nogc nothrow
    {
        immutable size_t t = atomicLoad!(MemoryOrder.raw)(tail);
        immutable size_t h = atomicLoad!(MemoryOrder.acq)(head);
        if ((t - h) >= Capacity)
            return false;
        slots[t & MASK] = upd;
        atomicStore!(MemoryOrder.rel)(tail, t + 1);
        return true;
    }

    /// Pops one ARP update for the consumer shard. Returns false if empty.
    bool pop(out ArpUpdate upd) @trusted @nogc nothrow
    {
        immutable size_t h = atomicLoad!(MemoryOrder.raw)(head);
        immutable size_t t = atomicLoad!(MemoryOrder.acq)(tail);
        if (h == t)
            return false;
        upd = slots[h & MASK];
        atomicStore!(MemoryOrder.rel)(head, h + 1);
        return true;
    }
}

/// Matrix of SPSC rings propagating learned ARP mappings across active shards.
struct ArpPropagationBusT(ushort MaxShards = MAX_FLOW_SHARDS)
{
    static assert(MaxShards >= 1 && MaxShards <= MAX_FLOW_SHARDS);

@safe @nogc nothrow:
    private ArpSpscRing!16[MaxShards][MaxShards] rings;
    private ushort shardCount;

    /// Initializes the bus for count active shards.
    void init(ushort count) @trusted
    {
        shardCount = count <= MaxShards ? count : MaxShards;
        foreach (s; 0 .. shardCount)
            foreach (d; 0 .. shardCount)
                rings[s][d].reset();
    }

    /// Publishes an IP-to-MAC mapping from sourceShard to all peer shards.
    void publishFrom(ushort sourceShard, const ref ubyte[4] ip, const ref ubyte[6] mac, ulong nowMs) @trusted
    {
        if (sourceShard >= shardCount || shardCount <= 1)
            return;
        ArpUpdate upd = ArpUpdate(ip, mac, nowMs);
        foreach (ushort dst; 0 .. shardCount)
        {
            if (dst != sourceShard)
                rings[sourceShard][dst].push(upd);
        }
    }

    /// Drains all queued ARP updates into targetShard's local ArpCache.
    size_t drainTo(ushort targetShard, ref ArpCache cache) @trusted
    {
        if (targetShard >= shardCount || shardCount <= 1)
            return 0;
        size_t applied = 0;
        foreach (ushort src; 0 .. shardCount)
        {
            if (src == targetShard)
                continue;
            ArpUpdate upd;
            while (rings[src][targetShard].pop(upd))
            {
                cache.update(upd.ipAddr, upd.macAddr, upd.updatedMs);
                applied += 1;
            }
        }
        return applied;
    }
}

/// Default ARP propagation bus sizing up to MAX_FLOW_SHARDS shards.
alias ArpPropagationBus = ArpPropagationBusT!MAX_FLOW_SHARDS;

/// Resolved IPv6-to-MAC mapping propagated across shards.
struct NdpUpdate
{
    ubyte[16] ipAddr;
    ubyte[6] macAddr;
    ulong updatedMs;
}

/// Lock-free single-producer single-consumer ring for cross-shard NDP updates.
struct NdpSpscRing(size_t Capacity = 16)
{
    static assert(Capacity >= 2 && (Capacity & (Capacity - 1)) == 0,
            "NdpSpscRing Capacity must be a power of two >= 2.");

    private enum size_t MASK = Capacity - 1;
    private NdpUpdate[Capacity] slots;
    align(64) private shared size_t head;
    align(64) private shared size_t tail;

    /// Resets head and tail cursors during single-thread initialization.
    void reset() @trusted @nogc nothrow
    {
        atomicStore!(MemoryOrder.raw)(head, 0);
        atomicStore!(MemoryOrder.raw)(tail, 0);
    }

    /// Pushes one NDP update from the producer shard. Returns false if full.
    bool push(const ref NdpUpdate upd) @trusted @nogc nothrow
    {
        immutable size_t t = atomicLoad!(MemoryOrder.raw)(tail);
        immutable size_t h = atomicLoad!(MemoryOrder.acq)(head);
        if ((t - h) >= Capacity)
            return false;
        slots[t & MASK] = upd;
        atomicStore!(MemoryOrder.rel)(tail, t + 1);
        return true;
    }

    /// Pops one NDP update for the consumer shard. Returns false if empty.
    bool pop(out NdpUpdate upd) @trusted @nogc nothrow
    {
        immutable size_t h = atomicLoad!(MemoryOrder.raw)(head);
        immutable size_t t = atomicLoad!(MemoryOrder.acq)(tail);
        if (h == t)
            return false;
        upd = slots[h & MASK];
        atomicStore!(MemoryOrder.rel)(head, h + 1);
        return true;
    }
}

/// Matrix of SPSC rings propagating learned NDP mappings across active shards.
struct NdpPropagationBusT(ushort MaxShards = MAX_FLOW_SHARDS)
{
    static assert(MaxShards >= 1 && MaxShards <= MAX_FLOW_SHARDS);

@safe @nogc nothrow:
    private NdpSpscRing!16[MaxShards][MaxShards] rings;
    private ushort shardCount;

    /// Initializes the bus for count active shards.
    void init(ushort count) @trusted
    {
        shardCount = count <= MaxShards ? count : MaxShards;
        foreach (s; 0 .. shardCount)
            foreach (d; 0 .. shardCount)
                rings[s][d].reset();
    }

    /// Publishes an IPv6-to-MAC mapping from sourceShard to all peer shards.
    void publishFrom(ushort sourceShard, const ref ubyte[16] ip, const ref ubyte[6] mac, ulong nowMs) @trusted
    {
        if (sourceShard >= shardCount || shardCount <= 1)
            return;
        NdpUpdate upd = NdpUpdate(ip, mac, nowMs);
        foreach (ushort dst; 0 .. shardCount)
        {
            if (dst != sourceShard)
                rings[sourceShard][dst].push(upd);
        }
    }

    /// Drains all queued NDP updates into targetShard's local NdpCache.
    size_t drainTo(ushort targetShard, ref NdpCache cache) @trusted
    {
        if (targetShard >= shardCount || shardCount <= 1)
            return 0;
        size_t applied = 0;
        foreach (ushort src; 0 .. shardCount)
        {
            if (src == targetShard)
                continue;
            NdpUpdate upd;
            while (rings[src][targetShard].pop(upd))
            {
                if (!cache.hasEntry(upd.ipAddr))
                {
                    cache.insertStatic(upd.ipAddr, upd.macAddr, upd.updatedMs);
                    applied += 1;
                }
            }
        }
        return applied;
    }
}

/// Default NDP propagation bus sizing up to MAX_FLOW_SHARDS shards.
alias NdpPropagationBus = NdpPropagationBusT!MAX_FLOW_SHARDS;

/// Single-owner socket shard owning its stack, endpoints, and descriptor range.
struct SocketShardT(SocketLimits L = TestLimits)
{
@safe @nogc nothrow:
    alias Table = SocketTableT!L;

    Ipv4Stack stack;
    Ipv6Stack stack6;
    bool ipv6Enabled;
    UdpEndpointT!L udp;
    TcpEndpointT!L tcp;
    Table table;
    static if (L.externalRings)
    {
        ubyte[9216] rxBuf;
        ubyte[9216] txBuf;
    }
    else
    {
        ubyte[2048] rxBuf;
        ubyte[3072] txBuf; // fits one GSO frame: 2x1460 payload plus headers
        // (ticket 81e97e63fb; was 2048 for single-MSS frames)
    }
    ubyte[Table.NDESCRIPTORS] prevReady;
    uint[Table.NDESCRIPTORS] prevGen; // slot generations (ticket 583967efd0)
    // OS handle snapshot per descriptor (ticket 4320fdb3f7). A wake
    // that fires before accept() or a poll hook attaches the posix
    // socket handle has no file to reach, so the pass commits the
    // level and drops the delta. The snapshot lets the next pass
    // replay that level once the descriptor is tracked.
    void*[Table.NDESCRIPTORS] prevHandle;
    ushort shardId;
    ushort shardCount = 1;
    ushort queueId;
    ulong steerSeed = DEFAULT_FLOW_STEER_SEED;
    FlowSteerConfig steerCfg;
    bool strictSteering = true;
    bool initialized;
    ShardStats stats;
    size_t txHoldLen; // frame held in txBuf on TX saturation (ticket 85f7fd8cdb)
    TxOffloadMark txHoldMark; // held frame's offload marks (tickets f68a61f8b4, 81e97e63fb)
    PosixWakeFn wakeFn;
    void* wakeCtx;
    alias FrameTapFn = void function(void* ctx, const(ubyte)[] frame) @trusted @nogc nothrow;
    FrameTapFn txTapFn;
    void* txTapCtx;
    private ArpPropagationBus* arpBus_;
    private NdpPropagationBus* ndpBus_;

    /// Initializes this shard in place for shard id of totalShards.
    bool init(ushort id, ushort totalShards, const ref Ipv4Config cfg,
            ulong seed = DEFAULT_FLOW_STEER_SEED)
    {
        FlowSteerConfig sc = FlowSteerConfig.defaultSoftware(seed);
        return init(id, totalShards, cfg, sc);
    }

    /// Initializes this shard in place with an explicit FlowSteerConfig.
    bool init(ushort id, ushort totalShards, const ref Ipv4Config cfg,
            const ref FlowSteerConfig steerConfig)
    {
        if (totalShards == 0 || totalShards > MAX_FLOW_SHARDS || id >= totalShards)
            return false;
        prevReady[] = 0;
        prevGen[] = 0;
        prevHandle[] = null;
        stats = ShardStats.init;
        txHoldMark = TxOffloadMark.init;
        if (!stack.init(cfg))
            return false;
        if (!tcp.policy.bsd_arch && !tcp.policy.linux_arch && !tcp.policy.windows_arch)
            tcp.policy = defaultPolicy;
        if (!table.configureShardWithConfig(id, totalShards, steerConfig))
            return false;
        if (!table.link(&stack, &udp, &tcp))
            return false;
        shardId = id;
        shardCount = totalShards;
        queueId = id;
        steerSeed = steerConfig.seed;
        steerCfg = steerConfig;
        strictSteering = true;
        initialized = true;
        return true;
    }

    /// Updates the steering configuration on this shard and its socket table.
    void setSteerConfig(const ref FlowSteerConfig cfg)
    {
        steerCfg = cfg;
        steerSeed = cfg.seed;
        table.setSteerConfig(cfg);
    }

    /// Returns the active steering configuration of this shard.
    ref const(FlowSteerConfig) steerConfig() const return
    {
        return steerCfg;
    }

    /// Attaches or detaches the lock-free cross-shard ARP propagation bus.
    void attachArpBus(ArpPropagationBus* bus) @trusted
    {
        arpBus_ = bus;
    }

    /// Drains any ARP entries learned by peer shards into this shard's cache.
    size_t syncArpUpdates() @trusted
    {
        if (!initialized || arpBus_ is null)
            return 0;
        return arpBus_.drainTo(shardId, stack.arp);
    }

    /// Initializes the optional IPv6 stack and links it into this shard's table.
    bool initV6(const ref Ipv6Config cfg, ulong nowMs = 0)
    {
        if (!initialized)
            return false;
        if (!stack6.init(cfg, nowMs))
            return false;
        if (!table.linkV6(&stack6))
            return false;
        ipv6Enabled = true;
        return true;
    }

    /// Attaches or detaches the lock-free cross-shard NDP propagation bus.
    void attachNdpBus(NdpPropagationBus* bus) @trusted
    {
        ndpBus_ = bus;
    }

    /// Drains any NDP entries learned by peer shards into this shard's cache.
    size_t syncNdpUpdates() @trusted
    {
        if (!initialized || !ipv6Enabled || ndpBus_ is null)
            return 0;
        return ndpBus_.drainTo(shardId, stack6.ndp);
    }

    /// Returns the first descriptor owned by this shard.
    int fdBase() const pure
    {
        return table.descriptorBase();
    }

    /// Returns the exclusive upper descriptor bound of this shard.
    int fdEnd() const pure
    {
        return table.descriptorEnd();
    }

    /// Returns the number of active TCP descriptors on this shard.
    size_t activeTcpCount() const pure
    {
        return initialized ? table.activeTcpCount() : 0;
    }

    /// Returns the number of active UDP descriptors on this shard.
    size_t activeUdpCount() const pure
    {
        return initialized ? table.activeUdpCount() : 0;
    }

    /// Returns the number of TIME_WAIT records on this shard.
    size_t timeWaitCount() const pure
    {
        return initialized ? table.timeWaitCount() : 0;
    }

    /// Returns the earliest armed timer deadline on this shard in ms, or ulong.max.
    ulong nextTimerDeadlineMs() const pure
    {
        return initialized ? table.earliestTimerDeadlineMs() : ulong.max;
    }

    /// Sets the optional microsecond clock for sub-ms BBR pacing.
    void setClockUs(ulong nowUs) pure
    {
        if (initialized)
            table.setClockUs(nowUs);
    }

    /// Returns the earliest pending microsecond BBR pacing deadline, or ulong.max.
    ulong nextPacingDeadlineUs() const pure
    {
        return initialized ? table.earliestPacingDeadlineUs() : ulong.max;
    }

    /// Sets the runtime congestion control algorithm on this shard's table.
    void setCongestionAlgo(CongestionAlgo algo) pure
    {
        if (initialized)
            table.congestion(algo);
    }

    /// Sets the active-open establishment limit on this shard's table
    /// in milliseconds (ticket d54f7295cf). A value of 0 keeps the
    /// pinned model default.
    void setConnectTimeoutMs(ulong ms) pure
    {
        if (initialized)
            table.setConnectTimeoutMs(ms);
    }

    /// Attaches caller-owned mmap TX and RX ring arenas to this shard's table.
    bool attachRingArenas(ubyte[] txArena, ubyte[] rxArena, size_t ringBytes) @trusted
    {
        return table.attachRingArenas(txArena, rxArena, ringBytes);
    }

    /// Returns the active per-socket TX/RX ring size in bytes.
    size_t effectiveRingBytes() const pure
    {
        return table.effectiveRingBytes();
    }

    /// Returns true when fd belongs to this shard's descriptor range.
    bool ownsFd(int fd) const pure
    {
        return table.ownsDescriptor(fd);
    }

    /// Sets the readiness wake callback for this shard.
    void setWakeCallback(PosixWakeFn fn, void* ctx = null) @trusted
    {
        wakeFn = fn;
        wakeCtx = ctx;
        if (initialized && posixShardForFd(fdBase()) == shardId)
            setPosixShardWake(shardId, fn, ctx);
    }

    /// Attaches or detaches a private PolicyState owned solely by this shard.
    void attachPolicy(PolicyState* policy) @trusted
    {
        table.attachPolicy(policy);
    }

    /// Returns the attached PolicyState pointer, or null when inactive.
    const(PolicyState)* activePolicy() const
    {
        return table.activePolicy();
    }

    /// Registers this shard and its descriptor range with the POSIX
    /// bridge. sinkGso declares that flush stages GSO-marked frames; the
    /// table merges only when it is set (ticket b6e694596f).
    bool registerWithBridge(GlueFlush flush = null, bool sinkGso = false) @trusted
    {
        if (!initialized)
            return false;
        return registerPosixShard!L(shardId, &table, flush, wakeFn, wakeCtx, sinkGso);
    }

    /// Ingests one Ethernet frame, enforcing steering rules unless in hardwareRss mode.
    /// hwCsumValid reports a device hardware-validated frame (ticket f68a61f8b4).
    size_t ingest(const(ubyte)[] rxFrame, ulong nowMs, ubyte[] txFrameBuf,
            const bool hwCsumValid = false)
    {
        if (!initialized)
            return 0;
        if (shardCount > 1 && steerCfg.mode != FlowSteerMode.hardwareRss)
        {
            immutable FlowSteerResult sr = classifyFlowFrameWithConfig(rxFrame,
                    shardCount, steerCfg);
            if (strictSteering && sr.isFlow() && sr.shard != shardId)
            {
                stats.rxMissteered += 1;
                return 0;
            }
        }
        stats.rxFrames += 1;
        immutable size_t txLen = table.ingest(rxFrame, nowMs, txFrameBuf, hwCsumValid);
        if (arpBus_ !is null && shardCount > 1)
            propagateLearnedArp(rxFrame, nowMs);
        if (ipv6Enabled && ndpBus_ !is null && shardCount > 1)
            propagateLearnedNdp(rxFrame, nowMs);
        return txLen;
    }

    private void propagateLearnedNdp(const(ubyte)[] rxFrame, ulong nowMs) @trusted
    {
        PacketSlice ps = PacketSlice(rxFrame);
        EthHeader eth;
        if (!parseEthHeader(ps, eth) || eth.etherType() != ETH_P_IPV6)
            return;
        Ipv6Header ip6;
        if (!parseIpv6Header(ps, ip6) || !ip6.isValid())
            return;
        if (stack6.ndp.hasEntry(ip6.srcAddr))
        {
            immutable ptrdiff_t slot = stack6.ndp.findSlot(ip6.srcAddr);
            if (slot >= 0)
                ndpBus_.publishFrom(shardId, ip6.srcAddr, stack6.ndp.entries[slot].mac, nowMs);
        }
    }

    private void propagateLearnedArp(const(ubyte)[] rxFrame, ulong nowMs) @trusted
    {
        PacketSlice ps = PacketSlice(rxFrame);
        EthHeader eth;
        if (!parseEthHeader(ps, eth) || eth.etherType() != ETH_P_ARP)
            return;
        ArpHeader ah;
        if (!parseArpHeader(ps, ah))
            return;
        if (ah.htype() != ARP_HTYPE_ETHER || ah.ptype() != ETH_P_IP || ah.hlen != 6 || ah.plen != 4)
            return;
        if (stack.arp.hasEntry(ah.spa))
            arpBus_.publishFrom(shardId, ah.spa, ah.sha, nowMs);
    }

    /// Scans only this shard's dirty descriptors and delivers wake
    /// transitions (ticket 583967efd0). Polls with no event mark return
    /// in O(1): ready() is state-derived, so an unmarked descriptor
    /// cannot have transitioned since the last pass. A per-fd slot
    /// generation resets the prevReady snapshot when an index is reused.
    size_t deliverReadiness() @trusted
    {
        if (!initialized)
            return 0;
        if (!table.anyWakeEvents())
            return 0;
        size_t woken = 0;
        size_t cursor = 0;
        while (true)
        {
            immutable int i = table.nextWakeEvent(cursor);
            if (i < 0)
                break;
            immutable int fd = fdBase() + i;
            immutable ubyte cur = table.ready(fd);
            immutable uint gen = table.fdGenOf(i);
            void* handle = table.osSockHandleOf(fd);
            ubyte prev = prevReady[i];
            if (gen != prevGen[i] || (handle !is null && handle !is prevHandle[i]))
            {
                // A reused index starts from the closed state. So does a
                // descriptor that gains a posix socket handle: the pass that
                // ran before the handle existed had no file to wake, so its
                // level never reached an application. Replaying from the
                // closed state reports that level to the new handle (ticket
                // 4320fdb3f7). A detached handle keeps its snapshot, so a
                // close still reports its move to the empty level.
                prev = 0;
                prevGen[i] = gen;
            }
            prevHandle[i] = handle;
            table.clearWakeEvent(i);
            prevReady[i] = cur;
            bool dipTx, dipRx;
            table.takeWakeDip(fd, dipTx, dipRx);

            int evset;
            int evclr;
            computeWakeDelta(prev, cur, evset, evclr);
            // Ticket 1289ad1f34: an operation can drop the level and a
            // segment can raise it again before this pass runs. The
            // snapshot never saw the dip, so the delta above reports
            // nothing and a parked writer or reader sleeps forever.
            // The latched dip replays the rising edge.
            // Ticket 1289ad1f34: an operation can drop the level and a
            // segment can raise it again before this pass runs. The
            // snapshot never saw the dip, so the delta above reports
            // nothing and a parked writer or reader sleeps forever.
            // The latched dip replays the rising edge.
            if (dipTx && (cur & READY_WRITABLE) != 0)
                evset |= WAKE_POLLOUT;
            if (dipRx && (cur & READY_READABLE) != 0)
                evset |= WAKE_POLLIN;
            if (evset == 0 && evclr == 0)
                continue;

            if (wakeFn !is null)
            {
                wakeFn(shardId, fd, evset, evclr, wakeCtx);
                stats.wakeEvents += 1;
                woken += 1;
            }
            else if (routePosixWakeOnShard(shardId, fd, evset, evclr))
            {
                stats.wakeEvents += 1;
                woken += 1;
            }
        }
        return woken;
    }

    /// True when one fd in this shard carries an unconsumed app event
    /// (ticket 583967efd0 iteration helper).
    bool hasPendingEvent(int fd) const @trusted
    {
        return table.hasPendingEvent(fd);
    }

    /// Next absolute fd at or after the cursor with a pending app
    /// event, or -1. Does not consume the event.
    int nextEventFd(ref size_t cursor) const @trusted
    {
        return table.nextPendingEvent(cursor);
    }

    /// Drains RX frames from the queue pinned to this shard and ingests them.
    int drainQueueRx(Q)(ref Q queue, ref ulong nowMs, size_t maxBurst = 32) @trusted
    {
        if (!initialized || queue.queueId() != queueId)
            return -1;
        if (txHoldLen > 0)
            return 0; // TX backpressure outstanding: keep RX parked
        syncArpUpdates();
        queue.pollRx(maxBurst);
        if (queue.hasIoError())
            return -3;

        size_t len;
        ulong tsNs;
        bool hwCsumValid;
        while (queue.recvPacketChecked(rxBuf[], len, tsNs, hwCsumValid))
        {
            immutable ulong pktMs = tsNs / 1_000_000UL;
            if (pktMs > nowMs)
                nowMs = pktMs;
            immutable size_t txLen = ingest(rxBuf[0 .. len], nowMs, txBuf[], hwCsumValid);
            if (txLen > 0 && !stageTxOrHold(queue, txLen))
                break; // transient saturation: retry the held frame next pass
        }
        return 0;
    }

    /// Stages the frame currently in txBuf. On transient queue
    /// saturation it stays in txBuf, recorded in txHoldLen, for a retry
    /// on the next pump pass. Returns true when the queue took it
    /// (ticket 85f7fd8cdb). The table's offload marks ride with the
    /// frame (tickets f68a61f8b4, 81e97e63fb).
    bool stageTxOrHold(Q)(ref Q queue, size_t txLen) @trusted
    {
        if (txLen == 0)
            return true;
        stats.txFrames += 1;
        if (txTapFn !is null)
            txTapFn(txTapCtx, txBuf[0 .. txLen]);
        immutable TxOffloadMark mark = table.takeTxOffload();
        if (stageMarked(queue, mark, txLen))
            return true;
        txHoldLen = txLen; // txBuf already holds the frame
        txHoldMark = mark;
        return false;
    }

    /// Hands the frame to the queue carrying its offload marks. A GSO
    /// mark needs a queue type with stageTxGso (ticket 81e97e63fb);
    /// other queue types stage the frame plain, so a device without
    /// TSO4 never sees a GSO mark.
    private bool stageMarked(Q)(ref Q queue, const TxOffloadMark mark, size_t len) @trusted
    {
        static if (__traits(hasMember, Q, "stageTxGso"))
        {
            if (mark.gsoTcp4)
                return queue.stageTxGso(txBuf[0 .. len], mark.seed, mark.gsoSize);
        }
        static if (__traits(hasMember, Q, "stageTxMarked"))
        {
            if (mark.seed)
            {
                ushort csStart = 0;
                ushort csOff = 0;
                computeL4CsumOffsets(txBuf[0 .. len], csStart, csOff);
                return queue.stageTxMarked(txBuf[0 .. len], true, csStart, csOff);
            }
        }
        return queue.stageTxBatched(txBuf[0 .. len], mark.seed);
    }

    private static void computeL4CsumOffsets(const(ubyte)[] frame,
            out ushort csumStart, out ushort csumOffset) pure
    {
        csumStart = 0;
        csumOffset = 0;
        if (frame.length < ETH_HLEN + 20)
            return;
        immutable ushort etype = cast(ushort)((cast(ushort) frame[12] << 8) | frame[13]);
        if (etype == ETH_P_IP)
        {
            immutable size_t ihl = (frame[ETH_HLEN] & 0x0F) * 4;
            if (ihl < 20 || frame.length < ETH_HLEN + ihl + 8)
                return;
            immutable ubyte proto = frame[ETH_HLEN + 9];
            if (proto == 6)
            {
                csumStart = cast(ushort)(ETH_HLEN + ihl);
                csumOffset = 16;
            }
            else if (proto == 17)
            {
                csumStart = cast(ushort)(ETH_HLEN + ihl);
                csumOffset = 6;
            }
        }
        else if (etype == ETH_P_IPV6)
        {
            if (frame.length < ETH_HLEN + 48)
                return;
            immutable ubyte nh = frame[ETH_HLEN + 6];
            if (nh == 6)
            {
                csumStart = cast(ushort)(ETH_HLEN + 40);
                csumOffset = 16;
            }
            else if (nh == 17)
            {
                csumStart = cast(ushort)(ETH_HLEN + 40);
                csumOffset = 6;
            }
        }
    }

    /// Retries the held TX frame after a queue drain. True when nothing
    /// is held anymore.
    bool retryHeldTx(Q)(ref Q queue) @trusted
    {
        if (txHoldLen == 0)
            return true;
        if (!stageMarked(queue, txHoldMark, txHoldLen))
            return false;
        txHoldLen = 0;
        txHoldMark = TxOffloadMark.init;
        return true;
    }

    /// Fires due socket timers for this shard and stages produced frames on queue.
    int tickShardTimers(Q)(ref Q queue, ulong nowMs) @trusted
    {
        if (!initialized || queue.queueId() != queueId)
            return -1;
        if (txHoldLen > 0)
            return 0; // keep the held frame first in TX order
        size_t txLen;
        while (table.tickTimers(nowMs, txBuf[], txLen) > 0)
        {
            stats.timerFirings += 1;
            if (txLen > 0)
            {
                if (!stageTxOrHold(queue, txLen))
                    return 0; // transient saturation: the held frame retries
            }
        }
        if (ipv6Enabled)
        {
            immutable size_t v6Len = stack6.tickTimers(nowMs, txBuf[]);
            if (v6Len > 0)
            {
                if (!stageTxOrHold(queue, v6Len))
                    return 0;
            }
        }
        return 0;
    }

    /// Flushes up to maxSegs queued TX segments across pending TCP slots.
    size_t drainPendingTx(Q)(ref Q queue, ulong nowMs, size_t maxSegs = 64) @trusted
    {
        if (!initialized || txHoldLen > 0)
            return 0;
        table.resetPacingDeadline();
        size_t sent = 0;
        while (sent < maxSegs && txHoldLen == 0)
        {
            size_t txLen = 0;
            if (table.hasUdpPendingReady())
            {
                if (table.flushOneUdpPending(nowMs, txBuf[], txLen) && txLen > 0)
                {
                    sent += 1;
                    if (!stageTxOrHold(queue, txLen))
                        break;
                    continue;
                }
            }
            if (!table.flushOnePendingTx(nowMs, txBuf[], txLen) || txLen == 0)
                break;
            sent += 1;
            if (!stageTxOrHold(queue, txLen))
                break;
        }
        return sent;
    }

    /// Flushes staged TX frames on the queue pinned to this shard.
    /// Frames the device cannot take stay staged for the next pass.
    int flushQueueTx(Q)(ref Q queue) @trusted
    {
        if (!initialized || queue.queueId() != queueId)
            return -1;
        queue.flushAllTx();
        return 0;
    }

    /// Runs one full RX, timer, TX, and readiness cycle on the pinned queue.
    int pumpQueue(Q)(ref Q queue, ulong nowMs, size_t maxBurst = 32) @trusted
    {
        if (txHoldLen > 0)
        {
            queue.flushAllTx(); // drain the ring: the held frame needs room
            if (!retryHeldTx(queue))
            {
                deliverReadiness();
                return 0; // still saturated: stay parked this pass
            }
        }
        int rc = drainQueueRx(queue, nowMs, maxBurst);
        if (rc != 0)
            return rc;
        rc = tickShardTimers(queue, nowMs);
        if (rc != 0)
            return rc;
        rc = flushQueueTx(queue);
        if (rc != 0)
            return rc;
        deliverReadiness();
        return 0;
    }
}

/// Default SocketShard profile for tests.
alias SocketShard = SocketShardT!TestLimits;

/// Fixed-capacity set of per-queue socket shards steered by five-tuple hash.
struct ShardSetT(SocketLimits L = TestLimits, ushort MaxShards = 4)
{
    static assert(MaxShards >= 1 && MaxShards <= MAX_FLOW_SHARDS,
            "ShardSetT MaxShards must be in [1, MAX_FLOW_SHARDS].");

@safe @nogc nothrow:
    SocketShardT!L[MaxShards] shards;
    ArpPropagationBus arpBus;
    ushort activeCount;
    ulong steerSeed = DEFAULT_FLOW_STEER_SEED;
    FlowSteerConfig steerCfg;

    /// Initializes shardCount shards in place over the shared IPv4 config.
    bool init(ushort shardCount, const ref Ipv4Config cfg, ulong seed = DEFAULT_FLOW_STEER_SEED)
    {
        FlowSteerConfig sc = FlowSteerConfig.defaultSoftware(seed);
        return init(shardCount, cfg, sc);
    }

    /// Initializes shardCount shards in place with an explicit FlowSteerConfig.
    bool init(ushort shardCount, const ref Ipv4Config cfg, const ref FlowSteerConfig steerConfig) @trusted
    {
        if (shardCount == 0 || shardCount > MaxShards)
            return false;
        activeCount = shardCount;
        steerSeed = steerConfig.seed;
        steerCfg = steerConfig;
        arpBus.init(shardCount);
        foreach (ushort id; 0 .. shardCount)
        {
            if (!shards[id].init(id, shardCount, cfg, steerConfig))
                return false;
            shards[id].attachArpBus(&arpBus);
        }
        return true;
    }

    /// Attaches one private PolicyState instance per active shard.
    /// Returns false if policies has too few entries or reuses a pointer.
    bool attachPerShardPolicies(PolicyState*[] policies) @trusted
    {
        if (policies.length < activeCount)
            return false;
        foreach (ushort i; 0 .. activeCount)
        {
            if (policies[i] is null)
                continue;
            foreach (ushort j; cast(ushort)(i + 1) .. activeCount)
            {
                if (policies[j] == policies[i])
                    return false;
            }
        }
        foreach (ushort id; 0 .. activeCount)
            shards[id].attachPolicy(policies[id]);
        return true;
    }

    /// Attaches one private PolicyState instance to each shard and its queue.
    bool attachPerShardPolicies(Q)(PolicyState*[] policies, Q[] queues) @trusted
    {
        if (queues.length < activeCount || !attachPerShardPolicies(policies))
            return false;
        foreach (ushort id; 0 .. activeCount)
            queues[id].attachPolicy(policies[id]);
        return true;
    }

    /// Returns the number of initialized shards.
    ushort count() const pure
    {
        return activeCount;
    }

    /// Returns a reference to shard id.
    ref SocketShardT!L shard(ushort id) return
    {
        return shards[id];
    }

    /// Returns the owning shard id for descriptor fd, or -1 if unmapped.
    int shardForFd(int fd) const pure
    {
        if (fd < 0 || activeCount == 0)
            return -1;
        foreach (ushort id; 0 .. activeCount)
        {
            if (shards[id].ownsFd(fd))
                return cast(int) id;
        }
        return -1;
    }

    /// Classifies an inbound Ethernet frame without mutating any shard.
    FlowSteerResult classify(const(ubyte)[] rxFrame) const pure
    {
        return classifyFlowFrameWithConfig(rxFrame, activeCount, steerCfg);
    }

    /// Classifies rxFrame and steers it into the owning shard.
    /// Broadcasts ARP learning across all shards while emitting at most one reply.
    size_t ingestSteered(const(ubyte)[] rxFrame, ulong nowMs, ubyte[] txFrameBuf,
            out ushort targetShard, const bool hwCsumValid = false)
    {
        targetShard = 0;
        if (activeCount == 0)
            return 0;
        if (activeCount == 1)
            return shards[0].ingest(rxFrame, nowMs, txFrameBuf, hwCsumValid);

        immutable FlowSteerResult sr = classifyFlowFrameWithConfig(rxFrame, activeCount, steerCfg);
        if (sr.isArp())
        {
            immutable size_t txLen = shards[0].ingest(rxFrame, nowMs, txFrameBuf, hwCsumValid);
            foreach (ushort id; 1 .. activeCount)
                shards[id].syncArpUpdates();
            targetShard = 0;
            return txLen;
        }
        targetShard = sr.shard < activeCount ? sr.shard : 0;
        return shards[targetShard].ingest(rxFrame, nowMs, txFrameBuf, hwCsumValid);
    }

    /// Registers all active shards with the POSIX bridge using optional wake callbacks.
    bool registerAllWithBridge(PosixWakeFn wake = null, void* wakeCtx = null) @trusted
    {
        resetPosixBridge();
        foreach (ushort id; 0 .. activeCount)
        {
            if (wake !is null)
                shards[id].setWakeCallback(wake, wakeCtx);
            if (!shards[id].registerWithBridge(null))
                return false;
        }
        return true;
    }

    /// Registers all active shards with per-shard flush sinks and wake
    /// callbacks. sinkGsoCaps reports, per shard, which sinks stage
    /// GSO-marked frames; a missing entry declares none (ticket
    /// b6e694596f).
    bool registerAllWithBridge(const(GlueFlush)[] flushes,
            PosixWakeFn wake = null, void* wakeCtx = null, const bool[] sinkGsoCaps = null) @trusted
    {
        resetPosixBridge();
        foreach (ushort id; 0 .. activeCount)
        {
            if (wake !is null)
                shards[id].setWakeCallback(wake, wakeCtx);
            GlueFlush f = id < flushes.length ? flushes[id] : null;
            bool cap = sinkGsoCaps !is null && id < sinkGsoCaps.length && sinkGsoCaps[id];
            if (!shards[id].registerWithBridge(f, cap))
                return false;
        }
        return true;
    }
}

/// Convenience alias for a TestLimits ShardSet of N shards.
alias ShardSet(ushort N = 4) = ShardSetT!(TestLimits, N);

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

@("computeWakeDelta maps readiness changes to POSIX wake bits")
unittest
{
    int evset, evclr;
    computeWakeDelta(0, READY_READABLE | READY_WRITABLE, evset, evclr);
    assert(evset == (WAKE_POLLIN | WAKE_POLLOUT));
    assert(evclr == 0);

    computeWakeDelta(READY_READABLE | READY_WRITABLE, READY_ERROR, evset, evclr);
    assert(evset == WAKE_POLLERR);
    assert(evclr == (WAKE_POLLIN | WAKE_POLLOUT));
}

@("ShardSetT partitions descriptor ranges and rejects mis-steered flows")
unittest
{
    import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPPROTO_TCP, IPV4_HLEN_MIN, Ipv4Header,
        TCP_HLEN_MIN, TCP_SYN, TcpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader;
    import netkraft.net.wire.slice : MutPacketSlice;

    import core.stdc.stdlib : free, malloc;
    import core.stdc.string : memcpy;

    Ipv4Config cfg;
    cfg.localIp = [10, 0, 2, 15];
    cfg.netmask = [255, 255, 255, 0];
    cfg.gateway = [10, 0, 2, 2];
    cfg.localMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

    auto set = () @trusted {
        auto p = cast(ShardSet!4*) malloc((ShardSet!4).sizeof);
        assert(p !is null);
        static immutable ShardSet!4 proto;
        memcpy(p, &proto, (ShardSet!4).sizeof);
        return p;
    }();
    scope (exit)
        () @trusted { free(set); }();
    assert((*set).init(4, cfg));
    assert(set.count() == 4);

    foreach (ushort id; 0 .. 4)
    {
        assert(set.shard(id).fdBase() == id * SocketTable.NDESCRIPTORS);
        assert(set.shard(id).fdEnd() == (id + 1) * SocketTable.NDESCRIPTORS);
        assert(set.shardForFd(set.shard(id).fdBase()) == id);
        assert(set.shardForFd(set.shard(id).fdEnd() - 1) == id);
    }
    assert(set.shardForFd(-1) == -1);
    assert(set.shardForFd(4 * SocketTable.NDESCRIPTORS) == -1);

    // Build a valid TCP SYN packet and verify strict steering drops it on wrong shard.
    ubyte[64] syn;
    immutable size_t total = ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN;
    EthHeader eh;
    eh.dstMac = cfg.localMac;
    eh.srcMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    eh.etherType(ETH_P_IP);
    auto es = MutPacketSlice(syn[0 .. ETH_HLEN]);
    assert(writeEthHeader(es, eh));
    Ipv4Header ih;
    ih.setVersionIhl(4, 5);
    ih.totalLength(cast(ushort)(IPV4_HLEN_MIN + TCP_HLEN_MIN));
    ih.ttl = 64;
    ih.protocol = IPPROTO_TCP;
    ih.srcAddr = cfg.gateway;
    ih.dstAddr = cfg.localIp;
    auto is_ = MutPacketSlice(syn[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    assert(writeIpv4Header(is_, ih));
    TcpHeader th;
    th.srcPort(44444);
    th.dstPort(7);
    th.setDataOffset(5);
    th.flags = TCP_SYN;
    auto ts = MutPacketSlice(syn[ETH_HLEN + IPV4_HLEN_MIN .. total]);
    assert(writeTcpHeader(ts, th));

    const sr = set.classify(syn[0 .. total]);
    assert(sr.isFlow());
    immutable ushort owner = sr.shard;
    immutable ushort other = cast(ushort)((owner + 1) % 4);

    ubyte[256] txOut;
    assert(set.shard(other).ingest(syn[0 .. total], 10, txOut[]) == 0);
    assert(set.shard(other).stats.rxMissteered == 1);
    assert(set.shard(other).stats.rxFrames == 0);

    ushort routed;
    set.ingestSteered(syn[0 .. total], 10, txOut[], routed);
    assert(routed == owner);
    assert(set.shard(owner).stats.rxFrames == 1);
    assert(set.shard(owner).stats.rxMissteered == 0);
}
