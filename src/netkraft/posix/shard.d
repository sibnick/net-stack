/// Per-queue socket shards and pinned-queue pump helpers.
///
/// Each SocketShardT owns a private IPv4 stack, UDP endpoint, TCP
/// endpoint, and SocketTableT with a disjoint descriptor range. One
/// pump drives each shard against one pinned queue without locks.
module netkraft.posix.shard;

import netkraft.meta.config : SocketLimits, TestLimits;
import netkraft.net.classify : PolicyState;
import netkraft.net.flow_steer : DEFAULT_FLOW_STEER_SEED, FlowSteerResult,
    MAX_FLOW_SHARDS, classifyFlowFrame;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp.endpoint : TcpEndpointT;
import netkraft.net.udp.endpoint : UdpEndpointT;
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

/// Single-owner socket shard owning its stack, endpoints, and descriptor range.
struct SocketShardT(SocketLimits L = TestLimits)
{
@safe @nogc nothrow:
    alias Table = SocketTableT!L;

    Ipv4Stack stack;
    UdpEndpointT!L udp;
    TcpEndpointT!L tcp;
    Table table;
    ubyte[2048] rxBuf;
    ubyte[2048] txBuf;
    ubyte[Table.NDESCRIPTORS] prevReady;
    ushort shardId;
    ushort shardCount = 1;
    ushort queueId;
    ulong steerSeed = DEFAULT_FLOW_STEER_SEED;
    bool strictSteering = true;
    bool initialized;
    ShardStats stats;
    PosixWakeFn wakeFn;
    void* wakeCtx;

    /// Initializes this shard in place for shard id of totalShards.
    bool init(ushort id, ushort totalShards, const ref Ipv4Config cfg,
            ulong seed = DEFAULT_FLOW_STEER_SEED)
    {
        if (totalShards == 0 || totalShards > MAX_FLOW_SHARDS || id >= totalShards)
            return false;
        prevReady[] = 0;
        stats = ShardStats.init;
        if (!stack.init(cfg))
            return false;
        if (!table.configureShard(id, totalShards, seed))
            return false;
        if (!table.link(&stack, &udp, &tcp))
            return false;
        shardId = id;
        shardCount = totalShards;
        queueId = id;
        steerSeed = seed;
        initialized = true;
        return true;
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

    /// Attaches or detaches a shared PolicyState for this shard's SocketTable.
    void attachPolicy(PolicyState* policy) @trusted
    {
        table.attachPolicy(policy);
    }

    /// Registers this shard and its descriptor range with the POSIX bridge.
    bool registerWithBridge(GlueFlush flush = null) @trusted
    {
        if (!initialized)
            return false;
        return registerPosixShard!L(shardId, &table, flush, wakeFn, wakeCtx);
    }

    /// Ingests one Ethernet frame, rejecting mis-steered flows when strictSteering is true.
    size_t ingest(const(ubyte)[] rxFrame, ulong nowMs, ubyte[] txFrameBuf)
    {
        if (!initialized)
            return 0;
        if (shardCount > 1)
        {
            immutable FlowSteerResult sr = classifyFlowFrame(rxFrame, shardCount, steerSeed);
            if (strictSteering && sr.isFlow() && sr.shard != shardId)
            {
                stats.rxMissteered += 1;
                return 0;
            }
        }
        stats.rxFrames += 1;
        immutable size_t txLen = table.ingest(rxFrame, nowMs, txFrameBuf);
        if (txLen > 0)
            stats.txFrames += 1;
        return txLen;
    }

    /// Scans only this shard's descriptor range and delivers wake transitions.
    size_t deliverReadiness() @trusted
    {
        if (!initialized)
            return 0;
        size_t woken = 0;
        foreach (int i; 0 .. Table.NDESCRIPTORS)
        {
            immutable int fd = fdBase() + i;
            immutable ubyte cur = table.ready(fd);
            immutable ubyte prev = prevReady[i];
            if (cur == prev)
                continue;
            prevReady[i] = cur;

            int evset;
            int evclr;
            computeWakeDelta(prev, cur, evset, evclr);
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

    /// Drains RX frames from the queue pinned to this shard and ingests them.
    int drainQueueRx(Q)(ref Q queue, ref ulong nowMs, size_t maxBurst = 32) @trusted
    {
        if (!initialized || queue.queueId() != queueId)
            return -1;
        queue.pollRx(maxBurst);
        if (queue.hasIoError())
            return -3;

        size_t len;
        ulong tsNs;
        while (queue.recvPacket(rxBuf[], len, tsNs))
        {
            immutable ulong pktMs = tsNs / 1_000_000UL;
            if (pktMs > nowMs)
                nowMs = pktMs;
            immutable size_t txLen = ingest(rxBuf[0 .. len], nowMs, txBuf[]);
            if (txLen > 0 && !queue.stageTxBatched(txBuf[0 .. txLen]))
                return -4;
        }
        return 0;
    }

    /// Fires due socket timers for this shard and stages produced frames on queue.
    int tickShardTimers(Q)(ref Q queue, ulong nowMs) @trusted
    {
        if (!initialized || queue.queueId() != queueId)
            return -1;
        size_t txLen;
        while (table.tickTimers(nowMs, txBuf[], txLen) > 0)
        {
            stats.timerFirings += 1;
            if (txLen > 0)
            {
                stats.txFrames += 1;
                if (!queue.stageTxBatched(txBuf[0 .. txLen]))
                    return -4;
            }
        }
        return 0;
    }

    /// Flushes staged TX frames on the queue pinned to this shard.
    int flushQueueTx(Q)(ref Q queue) @trusted
    {
        if (!initialized || queue.queueId() != queueId)
            return -1;
        if (queue.txPending() > 0 && queue.flushAllTx() == 0)
            return -4;
        return 0;
    }

    /// Runs one full RX, timer, TX, and readiness cycle on the pinned queue.
    int pumpQueue(Q)(ref Q queue, ulong nowMs, size_t maxBurst = 32) @trusted
    {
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
    ushort activeCount;
    ulong steerSeed = DEFAULT_FLOW_STEER_SEED;

    /// Initializes shardCount shards in place over the shared IPv4 config.
    bool init(ushort shardCount, const ref Ipv4Config cfg,
            ulong seed = DEFAULT_FLOW_STEER_SEED)
    {
        if (shardCount == 0 || shardCount > MaxShards)
            return false;
        activeCount = shardCount;
        steerSeed = seed;
        foreach (ushort id; 0 .. shardCount)
        {
            if (!shards[id].init(id, shardCount, cfg, seed))
                return false;
        }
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
        return classifyFlowFrame(rxFrame, activeCount, steerSeed);
    }

    /// Classifies rxFrame and steers it into the owning shard.
    /// Broadcasts ARP learning across all shards while emitting at most one reply.
    size_t ingestSteered(const(ubyte)[] rxFrame, ulong nowMs, ubyte[] txFrameBuf,
            out ushort targetShard)
    {
        targetShard = 0;
        if (activeCount == 0)
            return 0;
        if (activeCount == 1)
            return shards[0].ingest(rxFrame, nowMs, txFrameBuf);

        immutable FlowSteerResult sr = classifyFlowFrame(rxFrame, activeCount, steerSeed);
        if (sr.isArp())
        {
            immutable size_t txLen = shards[0].ingest(rxFrame, nowMs, txFrameBuf);
            ubyte[64] discard;
            foreach (ushort id; 1 .. activeCount)
                shards[id].ingest(rxFrame, nowMs, discard[]);
            targetShard = 0;
            return txLen;
        }
        targetShard = sr.shard < activeCount ? sr.shard : 0;
        return shards[targetShard].ingest(rxFrame, nowMs, txFrameBuf);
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

    /// Registers all active shards with per-shard flush sinks and wake callbacks.
    bool registerAllWithBridge(const(GlueFlush)[] flushes, PosixWakeFn wake = null,
            void* wakeCtx = null) @trusted
    {
        resetPosixBridge();
        foreach (ushort id; 0 .. activeCount)
        {
            if (wake !is null)
                shards[id].setWakeCallback(wake, wakeCtx);
            GlueFlush f = id < flushes.length ? flushes[id] : null;
            if (!shards[id].registerWithBridge(f))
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
    import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPPROTO_TCP,
        IPV4_HLEN_MIN, Ipv4Header, TCP_HLEN_MIN, TCP_SYN, TcpHeader,
        writeEthHeader, writeIpv4Header, writeTcpHeader;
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
    scope (exit) () @trusted { free(set); }();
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
