/// Multi-queue flow steering and per-queue socket shard tests [Ticket 14d9afcff4].
///
/// Verifies descriptor range partitioning, five-tuple RSS steering,
/// per-queue NetdevQueueT pinning, POSIX bridge and wake routing,
/// steered ephemeral ports, and concurrent four-thread shard execution.
module netkraft.flow_sharding;

import core.atomic : atomicLoad, cas;
import core.stdc.stdlib : free, malloc;
import core.stdc.string : memcpy;
import core.thread : Thread;
import core.time : dur;
import netkraft.meta.config : SocketLimits, TestLimits;
import netkraft.net.classify : ClassifyVerdict, PolicyState, UDP_TOKEN_LEN, writeUdpToken;
import netkraft.net.flow_steer : DEFAULT_RSS_KEY, FlowSteerConfig, FlowSteerKind, FlowSteerMode, FlowSteerResult,
    SYMMETRIC_RSS_KEY, classifyFlowFrame, classifyFlowFrameWithConfig, shardForTuple;
import netkraft.net.flow_table : FlowTuple;
import netkraft.net.ipv4.arp : buildArpRequest;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp.endpoint : TcpEndpoint;
import netkraft.net.udp.endpoint : UdpEndpoint;
import netkraft.net.wire.checksum : internetChecksum, tcpChecksum, transportChecksum;
import netkraft.net.wire.endian : writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPPROTO_TCP, IPPROTO_UDP,
    IPV4_HLEN_MIN, Ipv4Header, TCP_ACK, TCP_FIN, TCP_HLEN_MIN, TCP_PSH,
    TCP_SYN, TcpHeader, UDP_HLEN, UdpHeader, parseIpv4Header,
    parseTcpHeader, parseUdpHeader, writeEthHeader, writeIpv4Header,
    writeTcpHeader, writeUdpHeader;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;
import netkraft.plat.unikraft.alloc : UkAllocOps, UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : NetdevQueueT, NetdevShim, NetdevStatus, UK_NETDEV_STATUS_MORE,
    UK_NETDEV_STATUS_SUCCESS, UkHwAddr, UkNetbuf, UkNetdevConf, UkNetdevInfo, UkNetdevOps;
import netkraft.plat.unikraft.ring : PacketRing;
import netkraft.posix.epoll : EPOLL_IN, EPOLL_OUT, POLL_IN, POLL_NVAL, POLL_OUT,
    glueEpollEvents, glueFcntlSetFl, gluePollOne;
import netkraft.posix.shard : ShardSet, SocketShard, SocketShardT, WAKE_POLLIN, WAKE_POLLOUT;
import netkraft.posix.socket : E_BADF, E_INVAL, READY_READABLE, SocketError,
    SocketTable, SocketType, bindThreadToPosixShard,
    bridgeAccept, bridgeBind, bridgeClose, bridgeConnect,
    bridgeCreate, bridgeCreateOnShard, bridgeGetPeerName,
    bridgeGetSockHandle, bridgeGetSockHandleOnShard, bridgeGetSockName,
    bridgeGetSockOptError,
    bridgeListen, bridgeRecvFrom, bridgeSendTo, bridgeSetSockHandle,
    bridgeSetSockHandleOnShard, bridgeSetReusePort, currentThreadPosixShard,
    posixShardCount, posixShardForFd, registerPosixShard, resetPosixBridge,
    routePosixWake, routePosixWakeOnShard;

@safe @nogc nothrow
{

    private enum ushort NUM_QUEUES = 4;
    private enum ushort ECHO_PORT = 7;
    private static immutable ubyte[4] GUEST_IP = [10, 0, 2, 15];
    private static immutable ubyte[4] PEER_IP = [10, 0, 2, 2];
    private static immutable ubyte[4] NETMASK = [255, 255, 255, 0];
    private static immutable ubyte[6] GUEST_MAC = [
        0x52, 0x54, 0x00, 0x12, 0x34, 0x56
    ];
    private static immutable ubyte[6] PEER_MAC = [
        0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc
    ];

    private T* allocInit(T)() @trusted @nogc nothrow
    {
        auto p = cast(T*) malloc(T.sizeof);
        assert(p !is null);
        static immutable T proto;
        memcpy(p, &proto, T.sizeof);
        return p;
    }

    private void freePtr(T)(T* p) @trusted @nogc nothrow
    {
        free(p);
    }

    private Ipv4Config defaultGuestCfg() pure
    {
        Ipv4Config cfg;
        cfg.localIp = GUEST_IP;
        cfg.netmask = NETMASK;
        cfg.gateway = PEER_IP;
        cfg.localMac = GUEST_MAC;
        return cfg;
    }

    private size_t buildTcpWire(const ref ubyte[6] dstMac, const ref ubyte[6] srcMac,
            const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, ushort srcPort,
            ushort dstPort, uint seq, uint ack, ubyte flags, ushort window,
            const(ubyte)[] payload, ubyte[] frame) pure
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
        th.setDataOffset(5);
        th.flags = flags;
        th.window(window);
        th.checksum(0);
        th.urgentPtr(0);

        auto fs = MutPacketSlice(frame[0 .. frameLen]);
        if (!writeEthHeader(fs, eth) || !writeIpv4Header(fs, ip))
            return 0;
        immutable size_t tcpOff = ETH_HLEN + IPV4_HLEN_MIN;
        auto ts = MutPacketSlice(frame[tcpOff .. tcpOff + tcpLen]);
        if (!writeTcpHeader(ts, th) || !ts.writeBytes(payload))
            return 0;

        writeU16BE(frame[tcpOff + 16 .. tcpOff + 18], tcpChecksum(srcIp, dstIp,
                frame[tcpOff .. tcpOff + tcpLen]));
        writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12],
                internetChecksum(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));
        return frameLen;
    }

    private size_t buildUdpWire(const ref ubyte[6] dstMac, const ref ubyte[6] srcMac,
            const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, ushort srcPort,
            ushort dstPort, const(ubyte)[] payload, ubyte[] frame) pure
    {
        immutable size_t udpLen = UDP_HLEN + payload.length;
        immutable size_t totalLen = IPV4_HLEN_MIN + udpLen;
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
        ip.protocol = IPPROTO_UDP;
        ip.srcAddr = srcIp;
        ip.dstAddr = dstIp;

        UdpHeader uh;
        uh.srcPort(srcPort);
        uh.dstPort(dstPort);
        uh.length(cast(ushort) udpLen);
        uh.checksum(0);

        auto fs = MutPacketSlice(frame[0 .. frameLen]);
        if (!writeEthHeader(fs, eth) || !writeIpv4Header(fs, ip))
            return 0;
        immutable size_t udpOff = ETH_HLEN + IPV4_HLEN_MIN;
        auto us = MutPacketSlice(frame[udpOff .. udpOff + udpLen]);
        if (!writeUdpHeader(us, uh) || !us.writeBytes(payload))
            return 0;

        ushort csum = transportChecksum(srcIp, dstIp, IPPROTO_UDP, frame[udpOff .. udpOff + udpLen]);
        if (csum == 0)
            csum = 0xFFFF;
        writeU16BE(frame[udpOff + 6 .. udpOff + 8], csum);
        writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12],
                internetChecksum(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));
        return frameLen;
    }

    // ---------------------------------------------------------------------------
    // Mock 4-queue RSS NIC device
    // ---------------------------------------------------------------------------

    private struct MockNicBuf
    {
        void* data;
        void* allocPtr;
        void* poolCtx;
        ushort len;
    }

    private struct MockQueueNic
    {
        PacketRing!64[NUM_QUEUES] rxWire;
        PacketRing!64[NUM_QUEUES] txWire;
        size_t[NUM_QUEUES] rxCalls;
        size_t[NUM_QUEUES] txCalls;
        void*[NUM_QUEUES] lastTxPool;
        void*[NUM_QUEUES] expectedTxPool;
        size_t[NUM_QUEUES] poolMismatch;
        bool started;
    }

    private @system @nogc nothrow
    {
        int nicInfo(void* dev, UkNetdevInfo* info)
        {
            info.maxRxQueues = NUM_QUEUES;
            info.maxTxQueues = NUM_QUEUES;
            info.maxMtu = 1500;
            info.nbEncapTx = 0;
            info.nbEncapRx = 0;
            info.ioAlign = 8;
            return 0;
        }

        int nicConf(void* dev, const(UkNetdevConf)* conf)
        {
            if (conf.nbRxQueues == 0 || conf.nbRxQueues > NUM_QUEUES
                    || conf.nbTxQueues == 0 || conf.nbTxQueues > NUM_QUEUES)
                return NetdevStatus.errInvalid;
            return 0;
        }

        int nicStart(void* dev)
        {
            (cast(MockQueueNic*) dev).started = true;
            return 0;
        }

        int nicStop(void* dev)
        {
            (cast(MockQueueNic*) dev).started = false;
            return 0;
        }

        int nicHwaddr(void* dev, UkHwAddr* addr)
        {
            addr.addrBytes = GUEST_MAC;
            return 1;
        }

        ushort nicMtu(void* dev)
        {
            return 1500;
        }

        UkNetbuf* nicAlloc(void* dev, void* allocator, size_t len, ushort headroom, ushort align_)
        {
            auto b = cast(MockNicBuf*) malloc(MockNicBuf.sizeof);
            if (b is null)
                return null;
            void* raw = malloc(len + headroom);
            if (raw is null)
            {
                free(b);
                return null;
            }
            b.data = (cast(ubyte*) raw) + headroom;
            b.allocPtr = raw;
            b.poolCtx = allocator;
            b.len = 0;
            return cast(UkNetbuf*) b;
        }

        void* nicData(UkNetbuf* pkt)
        {
            return (cast(MockNicBuf*) pkt).data;
        }

        ushort nicLen(UkNetbuf* pkt)
        {
            return (cast(MockNicBuf*) pkt).len;
        }

        void nicSetLen(UkNetbuf* pkt, ushort len)
        {
            (cast(MockNicBuf*) pkt).len = len;
        }

        void nicFree(void* dev, UkNetbuf* pkt)
        {
            if (pkt !is null)
            {
                free((cast(MockNicBuf*) pkt).allocPtr);
                free(cast(MockNicBuf*) pkt);
            }
        }

        int nicTx(void* dev, ushort qid, UkNetbuf* pkt)
        {
            auto nic = cast(MockQueueNic*) dev;
            auto b = cast(MockNicBuf*) pkt;
            if (!nic.started || qid >= NUM_QUEUES || b is null)
                return NetdevStatus.errInvalid;
            nic.txCalls[qid] += 1;
            nic.lastTxPool[qid] = b.poolCtx;
            if (nic.expectedTxPool[qid]!is null && b.poolCtx != nic.expectedTxPool[qid])
                nic.poolMismatch[qid] += 1;
            const(ubyte)[] view = (cast(const(ubyte)*) b.data)[0 .. b.len];
            if (!nic.txWire[qid].push(view, 0, 0))
                return NetdevStatus.errAgain;
            nicFree(dev, pkt);
            return UK_NETDEV_STATUS_SUCCESS;
        }

        int nicRx(void* dev, ushort qid, UkNetbuf** pkt)
        {
            auto nic = cast(MockQueueNic*) dev;
            if (!nic.started || qid >= NUM_QUEUES)
                return NetdevStatus.errInvalid;
            nic.rxCalls[qid] += 1;
            size_t idx;
            if (nic.rxWire[qid].empty() || !nic.rxWire[qid].acquireRead(idx))
                return 0;
            const view = nic.rxWire[qid].constSlotAt(idx).constSlice();
            UkNetbuf* nb = nicAlloc(dev, null, view.length, 0, 0);
            if (nb is null)
                return NetdevStatus.errNomem;
            (cast(ubyte*) nicData(nb))[0 .. view.length] = view[];
            nicSetLen(nb, cast(ushort) view.length);
            nic.rxWire[qid].releaseRead();
            *pkt = nb;
            return nic.rxWire[qid].empty() ? UK_NETDEV_STATUS_SUCCESS
                : (UK_NETDEV_STATUS_SUCCESS | UK_NETDEV_STATUS_MORE);
        }
    }

    private UkNetdevOps makeMockNicOps(ref MockQueueNic nic) @trusted
    {
        UkNetdevOps ops;
        ops.devHandle = &nic;
        ops.infoGetFn = &nicInfo;
        ops.configureFn = &nicConf;
        ops.startFn = &nicStart;
        ops.stopFn = &nicStop;
        ops.hwaddrGetFn = &nicHwaddr;
        ops.mtuGetFn = &nicMtu;
        ops.rxOneFn = &nicRx;
        ops.txOneFn = &nicTx;
        ops.allocNetbufFn = &nicAlloc;
        ops.netbufDataFn = &nicData;
        ops.netbufLengthFn = &nicLen;
        ops.netbufSetLengthFn = &nicSetLen;
        ops.freeNetbufFn = &nicFree;
        return ops;
    }

    private void setupEchoListeners(ref ShardSet!NUM_QUEUES set,
            out int[NUM_QUEUES] udpFds, out int[NUM_QUEUES] tcpListenFds)
    {
        static immutable ubyte[4] anyIp = [0, 0, 0, 0];
        foreach (ushort q; 0 .. NUM_QUEUES)
        {
            set.shard(q).stack.arp.update(PEER_IP, PEER_MAC, 1);
            set.shard(q).stack.arp.update(GUEST_IP, GUEST_MAC, 1);

            udpFds[q] = set.shard(q).table.socket(SocketType.dgram);
            assert(udpFds[q] >= 0);
            assert(set.shard(q).table.bind(udpFds[q], anyIp, ECHO_PORT) == SocketError.ok);

            tcpListenFds[q] = set.shard(q).table.socket(SocketType.stream);
            assert(tcpListenFds[q] >= 0);
            assert(set.shard(q).table.bind(tcpListenFds[q], anyIp, ECHO_PORT) == SocketError.ok);
            assert(set.shard(q).table.listen(tcpListenFds[q], 4) == SocketError.ok);
        }
    }

    private void serviceShardEcho(Q)(ref SocketShard shard, ref Q queue, int udpFd,
            int tcpListenFd, ref int[8] children, ref size_t childCount,
            ulong nowMs, ref ubyte[512] echoBuf, ref ubyte[2048] txBuf)
    {
        if (udpFd >= 0 && (shard.table.ready(udpFd) & READY_READABLE) != 0)
        {
            foreach (_; 0 .. 4)
            {
                size_t n;
                ubyte[4] srcIp;
                ushort srcPort;
                if (shard.table.recvFrom(udpFd, echoBuf[], n, srcIp,
                        srcPort) != SocketError.ok || n == 0)
                    break;
                size_t wrote, txLen;
                assert(shard.table.sendTo(udpFd, srcIp, srcPort,
                        echoBuf[0 .. n], nowMs, txBuf[], wrote, txLen) == SocketError.ok);
                assert(wrote == n);
                if (txLen > 0)
                {
                    shard.stats.txFrames += 1;
                    assert(queue.stageTxBatched(txBuf[0 .. txLen]));
                }
            }
        }
        while (tcpListenFd >= 0 && (shard.table.ready(tcpListenFd) & READY_READABLE) != 0)
        {
            int child;
            ubyte[4] pip;
            ushort pport;
            if (shard.table.accept(tcpListenFd, child, pip, pport) != SocketError.ok)
                break;
            assert(shard.ownsFd(child));
            if (childCount < children.length)
                children[childCount++] = child;
        }
        size_t i = 0;
        while (i < childCount)
        {
            int fd = children[i];
            bool done = false;
            while ((shard.table.ready(fd) & READY_READABLE) != 0)
            {
                size_t n;
                SocketError err = shard.table.recv(fd, echoBuf[], n);
                if (err == SocketError.ok && n > 0)
                {
                    size_t wrote, txLen;
                    assert(shard.table.send(fd, echoBuf[0 .. n], nowMs, txBuf[],
                            wrote, txLen) == SocketError.ok);
                    assert(wrote == n);
                    if (txLen > 0)
                    {
                        shard.stats.txFrames += 1;
                        assert(queue.stageTxBatched(txBuf[0 .. txLen]));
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
                size_t txLen;
                shard.table.close(fd, nowMs, txBuf[], txLen);
                if (txLen > 0)
                {
                    shard.stats.txFrames += 1;
                    assert(queue.stageTxBatched(txBuf[0 .. txLen]));
                }
                foreach (j; i .. childCount - 1)
                    children[j] = children[j + 1];
                childCount -= 1;
                continue;
            }
            i += 1;
        }
    }

    // ---------------------------------------------------------------------------
    // Test 1: Descriptor partitioning and single-owner isolation
    // ---------------------------------------------------------------------------

    @("sharding: descriptor ranges are disjoint and single-shard keeps base zero")
    unittest
    {
        SocketTable single;
        assert(single.descriptorBase() == 0);
        assert(single.descriptorEnd() == SocketTable.NDESCRIPTORS);
        assert(single.shardCount() == 1);
        int sUdp = single.socket(SocketType.dgram);
        int sTcp = single.socket(SocketType.stream);
        assert(sUdp == 0 && sTcp == SocketTable.MAX_UDP_SOCKETS);

        // Non-empty table must reject descriptor range changes.
        assert(!single.setDescriptorBase(16));
        assert(!single.configureShard(1, 2));

        auto set = allocInit!(ShardSet!NUM_QUEUES)();
        scope (exit)
            freePtr(set);
        auto cfg = defaultGuestCfg();
        assert((*set).init(NUM_QUEUES, cfg));
        foreach (ushort q; 0 .. NUM_QUEUES)
        {
            int expectedBase = q * SocketTable.NDESCRIPTORS;
            assert(set.shard(q).fdBase() == expectedBase);
            assert(set.shard(q).fdEnd() == expectedBase + SocketTable.NDESCRIPTORS);
            int ufd = set.shard(q).table.socket(SocketType.dgram);
            int tfd = set.shard(q).table.socket(SocketType.stream);
            assert(ufd == expectedBase);
            assert(tfd == expectedBase + SocketTable.MAX_UDP_SOCKETS);

            // Cross-shard isolation: other shards must reject foreign descriptors.
            ushort other = cast(ushort)((q + 1) % NUM_QUEUES);
            assert(!set.shard(other).table.isOpen(ufd));
            assert(!set.shard(other).table.isOpen(tfd));
            assert(set.shard(other).table.ready(tfd) == 0);
            assert(set.shard(other).table.bind(ufd, GUEST_IP, 7) == SocketError.invalid);
            ubyte[64] tmp;
            size_t txLen;
            assert(set.shard(other).table.close(tfd, 0, tmp[], txLen) == SocketError.invalid);
            assert(!set.shard(other).table.setOsSockHandle(ufd, null));
            assert(set.shard(other).table.osSockHandleOf(ufd) is null);
        }

        SocketTable badTbl;
        assert(!badTbl.setDescriptorBase(-1));
        assert(!badTbl.configureShard(4, 4));
        assert(!badTbl.configureShard(0, 0));
    }

    // ---------------------------------------------------------------------------
    // Test 2: Mock 4-queue RSS NIC + NetdevQueueT + SocketShardT TCP & UDP echo
    // ---------------------------------------------------------------------------

    @("sharding: 4-queue mock RSS steers TCP and UDP echo flows across pinned shards")
    unittest
    {
        auto nic = allocInit!MockQueueNic();
        scope (exit)
            freePtr(nic);
        UkNetdevOps ops = makeMockNicOps(*nic);
        auto shim = allocInit!NetdevShim();
        scope (exit)
            freePtr(shim);
        shim.setDriver(ops, UkAllocator.createDefault(), PlatformClock.createDefault());

        foreach (ushort q; 0 .. NUM_QUEUES)
        {
            void* pCtx = () @trusted {
                return cast(void*)(0xA000 + (q + 1) * 0x100);
            }();
            nic.expectedTxPool[q] = pCtx;
            auto pool = () @trusted {
                UkAllocOps o;
                o.ctx = pCtx;
                return UkAllocator.fromOps(o);
            }();
            assert(shim.bindRxQueuePool(q, pool));
            assert(shim.bindTxQueuePool(q, pool));
        }
        assert((*shim).init(64, 64, NUM_QUEUES, NUM_QUEUES));
        assert(shim.start());

        static struct QueueArray
        {
            NetdevQueueT!32[NUM_QUEUES] items;
        }

        auto queuesPtr = allocInit!QueueArray();
        scope (exit)
            freePtr(queuesPtr);
        auto queues = queuesPtr.items[];
        foreach (ushort q; 0 .. NUM_QUEUES)
            assert(shim.bindQueue(q, queues[q]));

        auto set = allocInit!(ShardSet!NUM_QUEUES)();
        scope (exit)
            freePtr(set);
        auto cfg = defaultGuestCfg();
        assert((*set).init(NUM_QUEUES, cfg));
        int[NUM_QUEUES] udpFds;
        int[NUM_QUEUES] tcpListenFds;
        setupEchoListeners(*set, udpFds, tcpListenFds);

        // Mismatched queue must be rejected immediately by pumpQueue.
        assert(set.shard(0).pumpQueue(queues[1], 10) == -1);

        // 1. UDP echo: steer 12 client flows across the 4 queues.
        uint[NUM_QUEUES] udpHits;
        ubyte[256] frameBuf;
        ubyte[256] rxOut;
        foreach (ushort k; 0 .. 12)
        {
            immutable ushort sport = cast(ushort)(30000 + k);
            static immutable ubyte[5] msg = ['u', 'd', 'p', '-', '0'];
            ubyte[5] payload = msg;
            payload[4] = cast(ubyte)('A' + k);
            immutable size_t flen = buildUdpWire(GUEST_MAC, PEER_MAC, PEER_IP,
                    GUEST_IP, sport, ECHO_PORT, payload[], frameBuf[]);
            assert(flen > 0);
            FlowSteerResult sr = classifyFlowFrame(frameBuf[0 .. flen], NUM_QUEUES);
            assert(sr.kind == FlowSteerKind.flowUdp);
            udpHits[sr.shard] += 1;

            assert(() @trusted {
                return nic.rxWire[sr.shard].push(frameBuf[0 .. flen], 0, 0);
            }());

            // Strict steering check: feeding a copy to another shard must drop as missteered.
            ushort wrongShard = cast(ushort)((sr.shard + 1) % NUM_QUEUES);
            assert(set.shard(wrongShard).ingest(frameBuf[0 .. flen], 10, rxOut[]) == 0);
            assert(set.shard(wrongShard).stats.rxMissteered >= 1);

            ulong nowMs = 10 + k;
            assert(set.shard(sr.shard).drainQueueRx(queues[sr.shard], nowMs) == 0);
            size_t n;
            ubyte[4] srcIp;
            ushort srcPort;
            assert(set.shard(sr.shard).table.recvFrom(udpFds[sr.shard],
                    rxOut[], n, srcIp, srcPort) == SocketError.ok);
            assert(n == payload.length && rxOut[0 .. n] == payload[]);
            assert(srcIp == PEER_IP && srcPort == sport);

            size_t wrote, txLen;
            assert(set.shard(sr.shard).table.sendTo(udpFds[sr.shard], srcIp,
                    srcPort, rxOut[0 .. n], nowMs, rxOut[], wrote, txLen) == SocketError.ok);
            assert(txLen > 0);
            assert(queues[sr.shard].stageTxBatched(rxOut[0 .. txLen]));
            assert(set.shard(sr.shard).flushQueueTx(queues[sr.shard]) == 0);

            size_t txIdx;
            assert(() @trusted {
                if (!nic.txWire[sr.shard].acquireRead(txIdx))
                    return false;
                const outSlice = nic.txWire[sr.shard].constSlotAt(txIdx).constSlice();
                PacketSlice ps = PacketSlice(outSlice[ETH_HLEN .. $]);
                Ipv4Header ih;
                UdpHeader uh;
                const ok = parseIpv4Header(ps, ih) && parseUdpHeader(ps, uh)
                    && uh.srcPort() == ECHO_PORT && uh.dstPort() == sport && ps.data() == payload[];
                nic.txWire[sr.shard].releaseRead();
                return ok;
            }());
        }
        foreach (ushort q; 0 .. NUM_QUEUES)
            assert(udpHits[q] > 0);

        // 2. TCP echo: steer 24 handshakes + retransmitted SYN + echo data + FIN across all 4 shards.
        uint[NUM_QUEUES] tcpHits;
        ubyte[2048] tmpTx;
        ubyte[512] echoBuf;
        int[8][NUM_QUEUES] children;
        size_t[NUM_QUEUES] childCount;

        foreach (ushort k; 0 .. 24)
        {
            immutable ushort sport = cast(ushort)(40000 + k);
            immutable uint clientIsn = 1000 + k * 100U;
            ubyte[256] synBuf;
            immutable size_t synLen = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP,
                    GUEST_IP, sport, ECHO_PORT, clientIsn, 0, TCP_SYN, 8192, null, synBuf[]);
            FlowSteerResult sr = classifyFlowFrame(synBuf[0 .. synLen], NUM_QUEUES);
            assert(sr.kind == FlowSteerKind.flowTcp);
            immutable ushort q = sr.shard;
            tcpHits[q] += 1;

            // Duplicate SYN (simulating retransmit) must steer to the exact same shard.
            assert(classifyFlowFrame(synBuf[0 .. synLen], NUM_QUEUES).shard == q);
            assert(() @trusted {
                return nic.rxWire[q].push(synBuf[0 .. synLen], 0, 0);
            }());

            ulong nowMs = 100 + k * 10;
            assert(set.shard(q).pumpQueue(queues[q], nowMs) == 0);

            // Read SYN,ACK emitted on queue q's txWire.
            uint srvIsn = 0;
            assert(() @trusted {
                size_t txIdx;
                if (!nic.txWire[q].acquireRead(txIdx))
                    return false;
                const outSlice = nic.txWire[q].constSlotAt(txIdx).constSlice();
                PacketSlice ps = PacketSlice(outSlice[ETH_HLEN + IPV4_HLEN_MIN .. $]);
                TcpHeader th;
                const ok = parseTcpHeader(ps, th) && th.isSyn() && th.isAck()
                    && th.ackNum() == clientIsn + 1 && th.dstPort() == sport;
                srvIsn = th.seqNum();
                nic.txWire[q].releaseRead();
                return ok;
            }());

            // Complete handshake (ACK) + send payload in PSH|ACK.
            ubyte[256] ackBuf;
            immutable size_t ackLen = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, sport,
                    ECHO_PORT, clientIsn + 1, srvIsn + 1, TCP_ACK, 8192, null, ackBuf[]);
            static immutable ubyte[7] msg = ['s', 'h', 'a', 'r', 'd', '-', '0'];
            ubyte[7] payload = msg;
            payload[6] = cast(ubyte)('0' + k);
            ubyte[256] dataBuf;
            immutable size_t dataLen = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, sport, ECHO_PORT,
                    clientIsn + 1, srvIsn + 1, TCP_ACK | TCP_PSH, 8192, payload[], dataBuf[]);

            assert(() @trusted {
                return nic.rxWire[q].push(ackBuf[0 .. ackLen], 0, 0)
                    && nic.rxWire[q].push(dataBuf[0 .. dataLen], 0, 0);
            }());
            assert(set.shard(q).drainQueueRx(queues[q], nowMs) == 0);
            // Drain ACK of data.
            assert(set.shard(q).flushQueueTx(queues[q]) == 0);
            assert(() @trusted {
                while (!nic.txWire[q].empty())
                {
                    size_t txIdx;
                    nic.txWire[q].acquireRead(txIdx);
                    nic.txWire[q].releaseRead();
                }
                return true;
            }());

            // Accept and echo on shard q, then flush reply via queues[q] and verify wire bytes.
            serviceShardEcho(set.shard(q), queues[q], -1, tcpListenFds[q],
                    children[q], childCount[q], nowMs + 1, echoBuf, tmpTx);
            assert(childCount[q] == 1);
            assert(set.shard(q).flushQueueTx(queues[q]) == 0);
            assert(() @trusted {
                size_t txIdx;
                if (!nic.txWire[q].acquireRead(txIdx))
                    return false;
                const outSlice = nic.txWire[q].constSlotAt(txIdx).constSlice();
                PacketSlice ps = PacketSlice(outSlice[ETH_HLEN + IPV4_HLEN_MIN .. $]);
                TcpHeader th;
                const ok = parseTcpHeader(ps, th) && th.dstPort() == sport && ps.data() == payload[];
                nic.txWire[q].releaseRead();
                return ok;
            }());

            // Close connection cleanly and exchange peer FIN+ACK so the slot releases.
            size_t closeLen;
            assert(set.shard(q).table.recv(children[q][0], echoBuf[],
                    closeLen) == SocketError.wouldBlock);
            assert(set.shard(q).table.close(children[q][0], nowMs + 2, tmpTx[],
                    closeLen) == SocketError.ok);
            childCount[q] = 0;
            if (closeLen > 0)
            {
                assert(queues[q].stageTxBatched(tmpTx[0 .. closeLen]));
                assert(set.shard(q).flushQueueTx(queues[q]) == 0);
            }
            ubyte[256] finBuf;
            immutable uint cliSeqEnd = cast(uint)(clientIsn + 1 + payload.length);
            immutable uint srvSeqEnd = cast(uint)(srvIsn + 1 + payload.length + 1);
            immutable size_t finLen = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, sport,
                    ECHO_PORT, cliSeqEnd, srvSeqEnd, TCP_FIN | TCP_ACK, 8192, null, finBuf[]);
            assert(() @trusted {
                return nic.rxWire[q].push(finBuf[0 .. finLen], 0, 0);
            }());
            assert(set.shard(q).pumpQueue(queues[q], nowMs + 3) == 0);
            // Drain txWire so nic doesn't fill.
            assert(() @trusted {
                while (!nic.txWire[q].empty())
                {
                    size_t txIdx;
                    nic.txWire[q].acquireRead(txIdx);
                    nic.txWire[q].releaseRead();
                }
                return true;
            }());
        }

        foreach (ushort q; 0 .. NUM_QUEUES)
        {
            assert(tcpHits[q] > 0);
            assert(nic.poolMismatch[q] == 0);
            assert(nic.rxCalls[q] > 0);
            assert(nic.txCalls[q] > 0);
        }
        shim.stop();
    }

    // ---------------------------------------------------------------------------
    // Test 3: Active outbound connect with steered ephemeral port
    // ---------------------------------------------------------------------------

    @(
            "sharding: outbound connect picks an ephemeral port that steers replies back to initiating shard")
    unittest
    {
        auto set = allocInit!(ShardSet!NUM_QUEUES)();
        scope (exit)
            freePtr(set);
        auto cfg = defaultGuestCfg();
        assert((*set).init(NUM_QUEUES, cfg));
        foreach (ushort q; 0 .. NUM_QUEUES)
        {
            set.shard(q).stack.arp.update(PEER_IP, PEER_MAC, 1);
            set.shard(q).stack.arp.update(GUEST_IP, GUEST_MAC, 1);
        }

        foreach (ushort q; 0 .. NUM_QUEUES)
        {
            int cli = set.shard(q).table.socket(SocketType.stream);
            assert(cli >= 0 && set.shard(q).ownsFd(cli));
            ubyte[1514] synBuf;
            size_t synLen;
            assert(set.shard(q).table.connect(cli, PEER_IP, 8080, 100,
                    synBuf[], synLen) == SocketError.wouldBlock);
            assert(synLen > 0);

            FlowSteerResult synSteer = set.classify(synBuf[0 .. synLen]);
            assert(synSteer.kind == FlowSteerKind.flowTcp);
            assert(synSteer.shard == q);

            ubyte[4] lip;
            ushort lport;
            assert(set.shard(q).table.localOf(cli, lip, lport));
            assert(lport >= 49152);
            auto tup = FlowTuple.fromBytes(GUEST_IP, lport, PEER_IP, 8080, IPPROTO_TCP);
            assert(shardForTuple(tup, NUM_QUEUES) == q);

            // Remote peer replies with SYN,ACK: classifyFlowFrame must steer it to shard q.
            uint cliIss, una, nxt, rnxt;
            assert(set.shard(q).table.seqOf(cli, cliIss, una, nxt, rnxt));
            ubyte[256] synAckBuf;
            immutable size_t saLen = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 8080,
                    lport, 9000, cliIss + 1, TCP_SYN | TCP_ACK, 8192, null, synAckBuf[]);
            ushort routed;
            ubyte[1514] ackOut;
            immutable size_t ackLen = set.ingestSteered(synAckBuf[0 .. saLen],
                    105, ackOut[], routed);
            assert(routed == q && ackLen > 0);

            import netkraft.proto.types : TcpState;

            TcpState st;
            assert(set.shard(q).table.stateOf(cli, st) && st == TcpState.ESTABLISHED);

            size_t finLen;
            assert(set.shard(q).table.close(cli, 110, ackOut[], finLen) == SocketError.ok);
        }
    }

    // ---------------------------------------------------------------------------
    // Test 4: POSIX bridge and netkraft_posix_wake shard routing
    // ---------------------------------------------------------------------------

    private struct WakeRecord
    {
        int shardId;
        int fd;
        int evset;
        int evclr;
    }

    private struct WakeLog
    {
        WakeRecord[64] entries;
        size_t count;
    }

    private __gshared WakeLog[NUM_QUEUES] testWakeLogs;
    private __gshared size_t[NUM_QUEUES] testFlushCounts;

    private void resetWakeLogs() @trusted nothrow @nogc
    {
        foreach (q; 0 .. NUM_QUEUES)
        {
            testWakeLogs[q] = WakeLog.init;
            testFlushCounts[q] = 0;
        }
    }

    private void recordWake(int shardId, int fd, int evset, int evclr, void* ctx) @trusted @nogc nothrow
    {
        if (shardId < 0 || shardId >= NUM_QUEUES)
            return;
        WakeLog* log = &testWakeLogs[shardId];
        if (log.count < log.entries.length)
            log.entries[log.count++] = WakeRecord(shardId, fd, evset, evclr);
    }

    private int flushShard0(const(ubyte)* d, size_t l) @trusted @nogc nothrow
    {
        testFlushCounts[0] += 1;
        return 1;
    }

    private int flushShard1(const(ubyte)* d, size_t l) @trusted @nogc nothrow
    {
        testFlushCounts[1] += 1;
        return 1;
    }

    private int flushShard2(const(ubyte)* d, size_t l) @trusted @nogc nothrow
    {
        testFlushCounts[2] += 1;
        return 1;
    }

    private int flushShard3(const(ubyte)* d, size_t l) @trusted @nogc nothrow
    {
        testFlushCounts[3] += 1;
        return 1;
    }

    @("sharding: POSIX bridge and wake events route strictly to owning shard")
    @trusted unittest
    {
        resetWakeLogs();
        auto set = allocInit!(ShardSet!NUM_QUEUES)();
        scope (exit)
            freePtr(set);
        auto cfg = defaultGuestCfg();
        assert((*set).init(NUM_QUEUES, cfg));
        foreach (ushort q; 0 .. NUM_QUEUES)
        {
            set.shard(q).stack.arp.update(PEER_IP, PEER_MAC, 1);
            set.shard(q).stack.arp.update(GUEST_IP, GUEST_MAC, 1);
        }

        static immutable flushes = [
            &flushShard0, &flushShard1, &flushShard2, &flushShard3,
        ];
        assert(set.registerAllWithBridge(flushes[], &recordWake, null));
        assert(posixShardCount() == NUM_QUEUES);

        int[NUM_QUEUES] udpFds;
        int[NUM_QUEUES] tcpFds;
        ubyte[4] anyIp = [0, 0, 0, 0];
        foreach (ushort q; 0 .. NUM_QUEUES)
        {
            udpFds[q] = bridgeCreateOnShard(q, 2); // SOCK_DGRAM
            assert(udpFds[q] == q * SocketTable.NDESCRIPTORS);
            assert(posixShardForFd(udpFds[q]) == q);
            assert(bridgeBind(udpFds[q], anyIp.ptr, ECHO_PORT) == 0);
            assert(glueFcntlSetFl(udpFds[q], 0) == 0);
            assert(gluePollOne(udpFds[q]) == POLL_OUT);
            assert(glueEpollEvents(udpFds[q]) == EPOLL_OUT);

            tcpFds[q] = bridgeCreateOnShard(q, 1); // SOCK_STREAM
            assert(tcpFds[q] == q * SocketTable.NDESCRIPTORS + SocketTable.MAX_UDP_SOCKETS);
            assert(posixShardForFd(tcpFds[q]) == q);
            assert(bridgeBind(tcpFds[q], anyIp.ptr, ECHO_PORT) == 0);
            assert(bridgeListen(tcpFds[q], 4) == 0);

            int handleTag = 1000 + q;
            void* h = () @trusted { return cast(void*)(cast(size_t) handleTag); }();
            bridgeSetSockHandle(udpFds[q], h);
            assert(bridgeGetSockHandle(udpFds[q]) == h);
            assert(bridgeGetSockHandleOnShard(q, udpFds[q]) == h);
            ushort wrong = cast(ushort)((q + 1) % NUM_QUEUES);
            assert(bridgeGetSockHandleOnShard(wrong, udpFds[q]) is null);
            assert(!routePosixWakeOnShard(wrong, udpFds[q], WAKE_POLLIN, 0));
        }

        // Deliver a UDP datagram to shard 2 and verify only shard 2 receives WAKE_POLLIN.
        static immutable ubyte[4] ping = ['p', 'i', 'n', 'g'];
        ubyte[128] udpPkt;
        immutable size_t ulen = buildUdpWire(GUEST_MAC, PEER_MAC, PEER_IP,
                GUEST_IP, 51234, ECHO_PORT, ping[], udpPkt[]);
        ubyte[1514] dummyTx;
        set.shard(2).strictSteering = false; // target shard 2 directly for deterministic wake test
        set.shard(2).ingest(udpPkt[0 .. ulen], 20, dummyTx[]);
        assert(set.shard(2).deliverReadiness() >= 1);

        bool sawShard2Wake = false;
        foreach (i; 0 .. testWakeLogs[2].count)
        {
            const w = testWakeLogs[2].entries[i];
            if (w.fd == udpFds[2] && (w.evset & WAKE_POLLIN) != 0)
                sawShard2Wake = true;
            assert(w.shardId == 2);
            assert(set.shard(2).ownsFd(w.fd));
        }
        assert(sawShard2Wake);

        // Shards 0, 1, 3 must have zero wakes for shard 2's descriptor.
        foreach (ushort q; 0 .. NUM_QUEUES)
        {
            if (q == 2)
                continue;
            foreach (i; 0 .. testWakeLogs[q].count)
                assert(testWakeLogs[q].entries[i].fd != udpFds[2]);
        }

        // Direct routePosixWake routes via posixShardForFd to the owning shard.
        size_t prevS1 = testWakeLogs[1].count;
        assert(routePosixWake(tcpFds[1], WAKE_POLLIN, 0));
        assert(testWakeLogs[1].count == prevS1 + 1);
        assert(testWakeLogs[1].entries[prevS1].shardId == 1);
        assert(testWakeLogs[1].entries[prevS1].fd == tcpFds[1]);

        // Send on shard 3 via bridgeSendTo exercises shard 3's own flush sink.
        immutable long sent = bridgeSendTo(udpFds[3], PEER_IP.ptr, 51234,
                ping.ptr, ping.length, 30);
        assert(sent == ping.length);
        assert(testFlushCounts[3] == 1);
        assert(testFlushCounts[0] == 0);

        // Invalid / unmapped descriptor queries return EBADF / POLL_NVAL.
        assert(posixShardForFd(-1) == -1);
        assert(posixShardForFd(NUM_QUEUES * SocketTable.NDESCRIPTORS) == -1);
        assert(glueFcntlSetFl(9999, 0) == -E_BADF);
        assert(gluePollOne(9999) == POLL_NVAL);
        assert(glueEpollEvents(9999) == 0);

        resetPosixBridge();
        assert(posixShardCount() == 0);
    }

    @("sharding: outbound UDP connect and sendTo steer ephemeral ports to owning shard")
    @safe @nogc nothrow unittest
    {
        FlowSteerConfig[2] cfgs = [
            FlowSteerConfig.defaultSoftware(),
            FlowSteerConfig.toeplitz(NUM_QUEUES, SYMMETRIC_RSS_KEY, 128),
        ];

        foreach (ref sc; cfgs)
        {
            auto set = allocInit!(ShardSet!NUM_QUEUES)();
            scope (exit)
                freePtr(set);
            auto cfg = defaultGuestCfg();
            assert((*set).init(NUM_QUEUES, cfg, sc));
            foreach (ushort q; 0 .. NUM_QUEUES)
            {
                set.shard(q).stack.arp.update(PEER_IP, PEER_MAC, 1);
                set.shard(q).stack.arp.update(GUEST_IP, GUEST_MAC, 1);
            }

            ubyte[256] frame;
            ubyte[1514] txBuf;
            ubyte[64] rxPayload;
            static immutable ubyte[6] connReq = ['u', 'c', 'o', 'n', 'n', '!'];
            static immutable ubyte[6] sendToReq = ['u', 's', 'e', 'n', 'd', '!'];

            foreach (ushort q; 0 .. NUM_QUEUES)
            {
                // Connected UDP socket picks a shard-steered ephemeral source port.
                int ufdConn = set.shard(q).table.socket(SocketType.dgram);
                assert(ufdConn >= q * SocketTable.NDESCRIPTORS);
                size_t txLen;
                assert(set.shard(q).table.connect(ufdConn, PEER_IP, 9001, 10,
                        txBuf[], txLen) == SocketError.ok);
                immutable ushort portConn = set.shard(q).table.localPortOf(ufdConn);
                assert(portConn >= 49152);

                size_t written;
                assert(set.shard(q).table.send(ufdConn, connReq[], 11, txBuf[],
                        written, txLen) == SocketError.ok);
                assert(written == connReq.length && txLen > 0);

                immutable size_t r1Len = buildUdpWire(GUEST_MAC, PEER_MAC,
                        PEER_IP, GUEST_IP, 9001, portConn, connReq[], frame[]);
                immutable FlowSteerResult sr1 = set.classify(frame[0 .. r1Len]);
                assert(sr1.kind == FlowSteerKind.flowUdp && sr1.shard == q);
                ushort targetShard;
                assert(set.ingestSteered(frame[0 .. r1Len], 12, txBuf[], targetShard) == 0);
                assert(targetShard == q);
                assert(set.shard(q).stats.rxMissteered == 0);

                size_t n;
                ubyte[4] srcIp;
                ushort srcPort;
                assert(set.shard(q).table.recvFrom(ufdConn, rxPayload[], n,
                        srcIp, srcPort) == SocketError.ok);
                assert(srcIp == PEER_IP && srcPort == 9001 && rxPayload[0 .. n] == connReq[]);

                // Unconnected UDP sendTo also picks a shard-steered ephemeral port.
                int ufdSendTo = set.shard(q).table.socket(SocketType.dgram);
                assert(ufdSendTo >= q * SocketTable.NDESCRIPTORS);
                assert(set.shard(q).table.sendTo(ufdSendTo, PEER_IP, 9002,
                        sendToReq[], 13, txBuf[], written, txLen) == SocketError.ok);
                assert(written == sendToReq.length && txLen > 0);
                immutable ushort portSendTo = set.shard(q).table.localPortOf(ufdSendTo);
                assert(portSendTo >= 49152 && portSendTo != portConn);

                immutable size_t r2Len = buildUdpWire(GUEST_MAC, PEER_MAC,
                        PEER_IP, GUEST_IP, 9002, portSendTo, sendToReq[], frame[]);
                immutable FlowSteerResult sr2 = set.classify(frame[0 .. r2Len]);
                assert(sr2.kind == FlowSteerKind.flowUdp && sr2.shard == q);
                assert(set.ingestSteered(frame[0 .. r2Len], 14, txBuf[], targetShard) == 0);
                assert(targetShard == q);
                assert(set.shard(q).stats.rxMissteered == 0);

                assert(set.shard(q).table.recvFrom(ufdSendTo, rxPayload[], n,
                        srcIp, srcPort) == SocketError.ok);
                assert(srcIp == PEER_IP && srcPort == 9002 && rxPayload[0 .. n] == sendToReq[]);
            }
        }
    }

    @("sharding: Toeplitz symmetric/asymmetric RSS and hardwareRss bypass")
    @safe @nogc nothrow unittest
    {
        ubyte[40][2] rssKeys = [SYMMETRIC_RSS_KEY, DEFAULT_RSS_KEY];
        foreach (kIdx, ref rssKey; rssKeys)
        {
            auto set = allocInit!(ShardSet!NUM_QUEUES)();
            scope (exit)
                freePtr(set);
            auto cfg = defaultGuestCfg();
            FlowSteerConfig sc = FlowSteerConfig.toeplitz(NUM_QUEUES, rssKey, 128);
            assert((*set).init(NUM_QUEUES, cfg, sc));
            foreach (ushort q; 0 .. NUM_QUEUES)
            {
                set.shard(q).stack.arp.update(PEER_IP, PEER_MAC, 1);
                set.shard(q).stack.arp.update(GUEST_IP, GUEST_MAC, 1);
            }

            ubyte[256] frame;
            ubyte[1514] txBuf;
            foreach (ushort q; 0 .. NUM_QUEUES)
            {
                int tfd = set.shard(q).table.socket(SocketType.stream);
                immutable ushort remotePort = cast(ushort)(8080 + q);
                size_t txLen;
                assert(set.shard(q).table.connect(tfd, PEER_IP, remotePort, 10,
                        txBuf[], txLen) == SocketError.wouldBlock);
                assert(txLen > 0);

                immutable ushort lport = set.shard(q).table.localPortOf(tfd);
                assert(lport >= 49152);
                uint cliIss, una, nxt, rnxt;
                assert(set.shard(q).table.seqOf(tfd, cliIss, una, nxt, rnxt));
                immutable size_t saLen = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, remotePort,
                        lport, 5000U + q, cliIss + 1U, TCP_SYN | TCP_ACK, 8192, null, frame[]);
                immutable FlowSteerResult sr = set.classify(frame[0 .. saLen]);
                assert(sr.kind == FlowSteerKind.flowTcp && sr.shard == q);

                if (kIdx == 0)
                {
                    // Symmetric RSS key routes forward and reverse directions to same shard.
                    ubyte[256] fwdFrame;
                    immutable size_t fwdLen = buildTcpWire(PEER_MAC, GUEST_MAC, GUEST_IP, PEER_IP,
                            lport, remotePort, 1001U, 0, TCP_SYN, 8192, null, fwdFrame[]);
                    assert(set.classify(fwdFrame[0 .. fwdLen]).shard == q);
                }

                ushort targetShard;
                immutable size_t ackLen = set.ingestSteered(frame[0 .. saLen],
                        15, txBuf[], targetShard);
                assert(targetShard == q && ackLen > 0);
                assert(set.shard(q).stats.rxMissteered == 0);
            }
        }

        // hardwareRss trusts NIC queue placement and clears missteered accounting.
        auto hwSet = allocInit!(ShardSet!NUM_QUEUES)();
        scope (exit)
            freePtr(hwSet);
        auto cfg = defaultGuestCfg();
        auto hwCfg = FlowSteerConfig.hardwareTrust();
        assert((*hwSet).init(NUM_QUEUES, cfg, hwCfg));
        foreach (ushort q; 0 .. NUM_QUEUES)
        {
            hwSet.shard(q).stack.arp.update(PEER_IP, PEER_MAC, 1);
            hwSet.shard(q).stack.arp.update(GUEST_IP, GUEST_MAC, 1);
        }
        int[NUM_QUEUES] udpFds;
        int[NUM_QUEUES] tcpListenFds;
        setupEchoListeners(*hwSet, udpFds, tcpListenFds);

        ushort portForShard3 = 0;
        foreach (ushort p; 50000 .. 52000)
        {
            auto tup = FlowTuple.fromBytes(GUEST_IP, ECHO_PORT, PEER_IP, p, IPPROTO_UDP);
            if (shardForTuple(tup, NUM_QUEUES) == 3)
            {
                portForShard3 = p;
                break;
            }
        }
        assert(portForShard3 != 0);

        static immutable ubyte[4] hwMsg = ['h', 'w', 'r', 's'];
        ubyte[128] hwFrame;
        ubyte[1514] hwTx;
        immutable size_t hwLen = buildUdpWire(GUEST_MAC, PEER_MAC, PEER_IP,
                GUEST_IP, portForShard3, ECHO_PORT, hwMsg[], hwFrame[]);
        hwSet.shard(0).ingest(hwFrame[0 .. hwLen], 20, hwTx[]);
        assert(hwSet.shard(0).stats.rxMissteered == 0);
        assert(hwSet.shard(0).stats.rxFrames == 1);

        ubyte[16] recvBuf;
        size_t n;
        ubyte[4] sip;
        ushort sport;
        assert(hwSet.shard(0).table.recvFrom(udpFds[0], recvBuf[], n, sip, sport) == SocketError.ok);
        assert(recvBuf[0 .. n] == hwMsg[]);
    }

} // @safe @nogc nothrow

// ---------------------------------------------------------------------------
// Test 5: 4-thread concurrent single-owner shard stress test
// ---------------------------------------------------------------------------

private struct ThreadWorkerArgs
{
    SocketShard* shard;
    NetdevQueueT!32* queue;
    PacketRing!64* rxWire;
    PacketRing!64* txWire;
    int udpFd;
    int tcpListenFd;
    ushort clientPortBase;
    ushort flowsToRun;
    WakeLog* wakeLog;
    bool passed;
}

private void threadWakeSink(int shardId, int fd, int evset, int evclr, void* ctx) @trusted @nogc nothrow
{
    auto log = cast(WakeLog*) ctx;
    if (log !is null && log.count < log.entries.length)
        log.entries[log.count++] = WakeRecord(shardId, fd, evset, evclr);
}

private class ShardWorkerThread : Thread
{
    ThreadWorkerArgs* arg;

    this(ThreadWorkerArgs* a)
    {
        // Reserve 128 MiB virtual stack+TLS so glibc leaves ample stack above
        // the large static TLS (.tdata) block of the combined test binary.
        super(&run, 128 * 1024 * 1024);
        arg = a;
    }

    private void run()
    {
        ubyte[256] frame;
        ubyte[512] echoBuf;
        ubyte[2048] txBuf;
        int[8] children;
        size_t childCount = 0;
        immutable ushort qid = arg.shard.shardId;
        immutable ushort sport = arg.clientPortBase;
        immutable uint isn = 20000U + qid * 1000U;

        // 1. Send TCP SYN into this shard's private RX queue.
        immutable size_t synLen = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP,
                GUEST_IP, sport, ECHO_PORT, isn, 0, TCP_SYN, 8192, null, frame[]);
        if (!arg.rxWire.push(frame[0 .. synLen], 0, 0))
            return;
        if (arg.shard.pumpQueue(*arg.queue, 1000) != 0)
            return;

        // Read SYN,ACK from private TX queue.
        size_t txIdx;
        if (!arg.txWire.acquireRead(txIdx))
            return;
        const saSlice = arg.txWire.constSlotAt(txIdx).constSlice();
        PacketSlice ps = PacketSlice(saSlice[ETH_HLEN + IPV4_HLEN_MIN .. $]);
        TcpHeader th;
        if (!parseTcpHeader(ps, th) || !th.isSyn() || !th.isAck())
        {
            arg.txWire.releaseRead();
            return;
        }
        immutable uint srvIsn = th.seqNum();
        arg.txWire.releaseRead();

        // 2. Send ACK + payload.
        immutable size_t ackLen = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP,
                sport, ECHO_PORT, isn + 1, srvIsn + 1, TCP_ACK, 8192, null, frame[]);
        if (!arg.rxWire.push(frame[0 .. ackLen], 0, 0))
            return;

        static immutable ubyte[6] msg = ['t', 'h', 'r', '-', 'q', '0'];
        ubyte[6] payload = msg;
        payload[5] = cast(ubyte)('0' + qid);
        immutable size_t dataLen = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, sport,
                ECHO_PORT, isn + 1, srvIsn + 1, TCP_ACK | TCP_PSH, 8192, payload[], frame[]);
        if (!arg.rxWire.push(frame[0 .. dataLen], 0, 0))
            return;

        ulong nowMs = 1005;
        if (arg.shard.drainQueueRx(*arg.queue, nowMs) != 0)
            return;
        if (arg.shard.flushQueueTx(*arg.queue) != 0)
            return;
        while (!arg.txWire.empty())
        {
            if (!arg.txWire.acquireRead(txIdx))
                break;
            arg.txWire.releaseRead();
        }

        serviceShardEcho(*arg.shard, *arg.queue, -1, arg.tcpListenFd,
                children, childCount, nowMs + 1, echoBuf, txBuf);
        if (childCount != 1)
            return;
        if (arg.shard.flushQueueTx(*arg.queue) != 0)
            return;
        if (!arg.txWire.acquireRead(txIdx))
            return;
        const echoSlice = arg.txWire.constSlotAt(txIdx).constSlice();
        PacketSlice eps = PacketSlice(echoSlice[ETH_HLEN + IPV4_HLEN_MIN .. $]);
        TcpHeader eth;
        const echoOk = parseTcpHeader(eps, eth) && eth.dstPort() == sport && eps.data() == payload[];
        arg.txWire.releaseRead();
        if (!echoOk)
            return;

        // Verify close + flush completes cleanly.
        size_t finLen;
        if (arg.shard.table.close(children[0], nowMs + 2, txBuf[], finLen) != SocketError.ok)
            return;
        if (finLen > 0)
            arg.queue.stageTxBatched(txBuf[0 .. finLen]);
        if (arg.shard.flushQueueTx(*arg.queue) != 0)
            return;
        arg.shard.deliverReadiness();

        // Verify every wake logged on this thread belongs strictly to this shard.
        foreach (i; 0 .. arg.wakeLog.count)
        {
            if (arg.wakeLog.entries[i].shardId != qid)
                return;
            if (!arg.shard.ownsFd(arg.wakeLog.entries[i].fd))
                return;
        }
        arg.passed = arg.shard.stats.rxMissteered == 0 && arg.shard.stats.rxFrames >= 3;
    }
}

@("sharding: 4 concurrent threads run independent shards with zero cross-shard interference")
@system unittest
{
    auto nic = allocInit!MockQueueNic();
    scope (exit)
        freePtr(nic);
    UkNetdevOps ops = makeMockNicOps(*nic);
    auto shim = allocInit!NetdevShim();
    scope (exit)
        freePtr(shim);
    shim.setDriver(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert((*shim).init(64, 64, NUM_QUEUES, NUM_QUEUES));
    assert(shim.start());

    static struct QueueArray
    {
        NetdevQueueT!32[NUM_QUEUES] items;
    }

    auto queuesPtr = allocInit!QueueArray();
    scope (exit)
        freePtr(queuesPtr);
    auto queues = queuesPtr.items[];
    foreach (ushort q; 0 .. NUM_QUEUES)
        assert(shim.bindQueue(q, queues[q]));

    auto set = allocInit!(ShardSet!NUM_QUEUES)();
    scope (exit)
        freePtr(set);
    auto cfg = defaultGuestCfg();
    assert((*set).init(NUM_QUEUES, cfg));
    int[NUM_QUEUES] udpFds;
    int[NUM_QUEUES] tcpListenFds;
    setupEchoListeners(*set, udpFds, tcpListenFds);

    WakeLog[NUM_QUEUES] threadWakes;
    ThreadWorkerArgs[NUM_QUEUES] wargs;

    // Pre-assign one distinct client port per shard that steers to that shard.
    ushort[NUM_QUEUES] steeredPorts;
    ushort candidate = 50000;
    size_t found = 0;
    while (found < NUM_QUEUES && candidate < 60000)
    {
        auto tup = FlowTuple.fromBytes(GUEST_IP, ECHO_PORT, PEER_IP, candidate, IPPROTO_TCP);
        immutable ushort q = shardForTuple(tup, NUM_QUEUES);
        if (steeredPorts[q] == 0)
        {
            steeredPorts[q] = candidate;
            found += 1;
        }
        candidate += 1;
    }
    assert(found == NUM_QUEUES);

    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        threadWakes[q] = WakeLog.init;
        set.shard(q).setWakeCallback(&threadWakeSink, &threadWakes[q]);
        wargs[q].shard = &set.shard(q);
        wargs[q].queue = &queues[q];
        wargs[q].rxWire = &nic.rxWire[q];
        wargs[q].txWire = &nic.txWire[q];
        wargs[q].udpFd = udpFds[q];
        wargs[q].tcpListenFd = tcpListenFds[q];
        wargs[q].clientPortBase = steeredPorts[q];
        wargs[q].flowsToRun = 1;
        wargs[q].wakeLog = &threadWakes[q];
        wargs[q].passed = false;
    }

    Thread[NUM_QUEUES] threads;
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        threads[q] = new ShardWorkerThread(&wargs[q]);
        threads[q].start();
    }

    foreach (ushort q; 0 .. NUM_QUEUES)
        threads[q].join();
    foreach (ushort q; 0 .. NUM_QUEUES)
        assert(wargs[q].passed);

    shim.stop();
}

// ---------------------------------------------------------------------------
// Test 6: TSan concurrent cross-shard ARP propagation
// ---------------------------------------------------------------------------

private struct ArpLearnWorkerArgs
{
    SocketShard* shard;
    NetdevQueueT!32* queue;
    bool doSend;
    bool passed;
}

private class ArpLearnWorkerThread : Thread
{
    ArpLearnWorkerArgs* arg;

    this(ArpLearnWorkerArgs* a)
    {
        super(&run, 128 * 1024 * 1024);
        arg = a;
    }

    private void run()
    {
        static immutable ubyte[4] learnedIp = [10, 0, 2, 77];
        static immutable ubyte[6] learnedMac = [
            0x02, 0x11, 0x22, 0x33, 0x44, 0x77
        ];
        static immutable ubyte[6] payload = ['a', 'r', 'p', '-', 'o', 'k'];

        ubyte[6] mac;
        bool resolved = false;
        ulong nowMs = 100;
        foreach (iter; 0 .. 2000)
        {
            nowMs = 100 + iter;
            if (arg.shard.drainQueueRx(*arg.queue, nowMs) != 0)
                return;
            if (arg.shard.flushQueueTx(*arg.queue) != 0)
                return;
            if (arg.shard.stack.arp.lookup(learnedIp, nowMs, mac) && mac == learnedMac)
            {
                resolved = true;
                break;
            }
            Thread.sleep(dur!"usecs"(100));
        }
        if (!resolved)
            return;

        if (arg.doSend)
        {
            int fd = arg.shard.table.socket(SocketType.dgram);
            if (fd < 0)
                return;
            ubyte[256] txBuf;
            size_t written;
            size_t txLen;
            if (arg.shard.table.sendTo(fd, learnedIp, 7777, payload[],
                    nowMs + 1, txBuf[], written, txLen) != SocketError.ok)
                return;
            if (written != payload.length || txLen == 0)
                return;
        }
        arg.passed = true;
    }
}

@("sharding: concurrent threads propagate learned ARP mappings lock-free")
@system unittest
{
    auto nic = allocInit!MockQueueNic();
    scope (exit)
        freePtr(nic);
    UkNetdevOps ops = makeMockNicOps(*nic);
    auto shim = allocInit!NetdevShim();
    scope (exit)
        freePtr(shim);
    shim.setDriver(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert((*shim).init(64, 64, NUM_QUEUES, NUM_QUEUES));
    assert(shim.start());

    static struct QueueArray
    {
        NetdevQueueT!32[NUM_QUEUES] items;
    }

    auto queuesPtr = allocInit!QueueArray();
    scope (exit)
        freePtr(queuesPtr);
    auto queues = queuesPtr.items[];
    foreach (ushort q; 0 .. NUM_QUEUES)
        assert(shim.bindQueue(q, queues[q]));

    auto set = allocInit!(ShardSet!NUM_QUEUES)();
    scope (exit)
        freePtr(set);
    auto cfg = defaultGuestCfg();
    assert((*set).init(NUM_QUEUES, cfg));

    static immutable ubyte[4] learnedIp = [10, 0, 2, 77];
    static immutable ubyte[6] learnedMac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x77];
    ubyte[64] arpFrame;
    size_t arpLen;
    assert(buildArpRequest(learnedIp, learnedMac, GUEST_IP, arpFrame[], arpLen));
    assert(nic.rxWire[0].push(arpFrame[0 .. arpLen], 0, 0));

    ArpLearnWorkerArgs[NUM_QUEUES] wargs;
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        wargs[q].shard = &set.shard(q);
        wargs[q].queue = &queues[q];
        wargs[q].doSend = q > 0;
        wargs[q].passed = false;
    }

    Thread[NUM_QUEUES] threads;
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        threads[q] = new ArpLearnWorkerThread(&wargs[q]);
        threads[q].start();
    }
    foreach (ushort q; 0 .. NUM_QUEUES)
        threads[q].join();
    foreach (ushort q; 0 .. NUM_QUEUES)
        assert(wargs[q].passed);

    shim.stop();
}

// ---------------------------------------------------------------------------
// Test 7: TSan POSIX bridge thread shard affinity enforcement
// ---------------------------------------------------------------------------

private struct AffinityBridgeArgs
{
    ushort shardId;
    WakeLog* wakeLog;
    bool passed;
}

private class AffinityBridgeThread : Thread
{
    AffinityBridgeArgs* arg;

    this(AffinityBridgeArgs* a)
    {
        super(&run, 128 * 1024 * 1024);
        arg = a;
    }

    private void run()
    {
        if (!bindThreadToPosixShard(arg.shardId))
            return;
        scope (exit)
            bindThreadToPosixShard(-1);
        if (currentThreadPosixShard() != arg.shardId)
            return;

        int fd = bridgeCreate(2); // SOCK_DGRAM
        if (fd < 0 || posixShardForFd(fd) != arg.shardId)
            return;

        ubyte[4] anyIp = [0, 0, 0, 0];
        if (bridgeBind(fd, anyIp.ptr, ECHO_PORT) != 0)
            return;
        if (glueFcntlSetFl(fd, 0) != 0)
            return;
        if (gluePollOne(fd) != POLL_OUT || glueEpollEvents(fd) != EPOLL_OUT)
            return;

        static immutable ubyte[4] ping = ['a', 'f', 'i', 'n'];
        if (bridgeSendTo(fd, PEER_IP.ptr, 51234, ping.ptr, ping.length, 30) != ping.length)
            return;
        if (!routePosixWake(fd, WAKE_POLLIN, 0))
            return;
        if (arg.wakeLog.count != 1
                || arg.wakeLog.entries[0].shardId != arg.shardId || arg.wakeLog.entries[0].fd != fd)
            return;

        // Access to a foreign shard descriptor fails for this bound thread.
        immutable ushort foreignQ = cast(ushort)((arg.shardId + 1) % NUM_QUEUES);
        immutable int foreignFd = foreignQ * SocketTable.NDESCRIPTORS;
        if (glueFcntlSetFl(foreignFd, 0) != -E_BADF)
            return;
        if (gluePollOne(foreignFd) != POLL_NVAL)
            return;
        if (glueEpollEvents(foreignFd) != 0)
            return;
        if (routePosixWake(foreignFd, WAKE_POLLIN, 0))
            return;

        if (bridgeClose(fd, 40) != 0)
            return;
        arg.passed = true;
    }
}

@("sharding: POSIX bridge enforces thread-bound shard ownership under TSan")
@system unittest
{
    resetWakeLogs();
    auto set = allocInit!(ShardSet!NUM_QUEUES)();
    scope (exit)
        freePtr(set);
    auto cfg = defaultGuestCfg();
    assert((*set).init(NUM_QUEUES, cfg));
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        set.shard(q).stack.arp.update(PEER_IP, PEER_MAC, 1);
        set.shard(q).stack.arp.update(GUEST_IP, GUEST_MAC, 1);
    }

    static immutable flushes = [
        &flushShard0, &flushShard1, &flushShard2, &flushShard3,
    ];
    assert(set.registerAllWithBridge(flushes[], &recordWake, null));
    scope (exit)
        resetPosixBridge();

    // Multi-shard bridge auto-assigns an unbound socket creation to
    // one registered shard instead of rejecting it. [Ticket b121c32b13]
    assert(currentThreadPosixShard() == -1);
    int autobind = bridgeCreate(2); // SOCK_DGRAM
    assert(autobind >= 0);
    assert(posixShardForFd(autobind) >= 0 && posixShardForFd(autobind) < NUM_QUEUES);
    assert(bridgeClose(autobind, 50) == 0);
    // Auto-assignment must not bind the calling thread.
    assert(currentThreadPosixShard() == -1);

    AffinityBridgeArgs[NUM_QUEUES] wargs;
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        wargs[q].shardId = q;
        wargs[q].wakeLog = &testWakeLogs[q];
        wargs[q].passed = false;
    }

    Thread[NUM_QUEUES] threads;
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        threads[q] = new AffinityBridgeThread(&wargs[q]);
        threads[q].start();
    }
    foreach (ushort q; 0 .. NUM_QUEUES)
        threads[q].join();
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        assert(wargs[q].passed);
        assert(testFlushCounts[q] == 1);
    }
}

// ---------------------------------------------------------------------------
// Test 7b: per-thread shard binding independence [Ticket 493b573ae0]
// ---------------------------------------------------------------------------

private __gshared int bindBarrierReady;

private struct PerThreadBindArgs
{
    ushort shardId;
    bool passed;
}

private class PerThreadBindThread : Thread
{
    PerThreadBindArgs* arg;

    this(PerThreadBindArgs* a)
    {
        super(&run, 128 * 1024 * 1024);
        arg = a;
    }

    private void waitAllBound() @trusted @nogc nothrow
    {
        while (atomicLoad(bindBarrierReady) < NUM_QUEUES)
            Thread.sleep(dur!"msecs"(1));
    }

    private void markBound() @trusted @nogc nothrow
    {
        for (;;)
        {
            immutable int seen = atomicLoad(bindBarrierReady);
            if (cas(&bindBarrierReady, seen, seen + 1))
                return;
        }
    }

    private void run()
    {
        if (!bindThreadToPosixShard(arg.shardId))
            return;
        scope (exit)
            bindThreadToPosixShard(-1);
        // Hold every thread at the barrier until all four are bound.
        // A process-wide binding cell would show the last bind for
        // all threads; a per-thread map keeps the four shards apart.
        markBound();
        waitAllBound();
        if (currentThreadPosixShard() != arg.shardId)
            return;

        int fd = bridgeCreate(2); // SOCK_DGRAM
        if (fd < 0 || posixShardForFd(fd) != arg.shardId)
            return;
        if (bridgeClose(fd, 50) != 0)
            return;
        arg.passed = true;
    }
}

@("sharding: thread-to-shard binding is per-thread, not process-wide")
@system unittest
{
    resetWakeLogs();
    auto set = allocInit!(ShardSet!NUM_QUEUES)();
    scope (exit)
        freePtr(set);
    auto cfg = defaultGuestCfg();
    assert((*set).init(NUM_QUEUES, cfg));
    static immutable flushes = [
        &flushShard0, &flushShard1, &flushShard2, &flushShard3,
    ];
    assert(set.registerAllWithBridge(flushes[], &recordWake, null));
    scope (exit)
        resetPosixBridge();

    bindBarrierReady = 0;
    PerThreadBindArgs[NUM_QUEUES] wargs;
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        wargs[q].shardId = q;
        wargs[q].passed = false;
    }

    Thread[NUM_QUEUES] threads;
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        threads[q] = new PerThreadBindThread(&wargs[q]);
        threads[q].start();
    }
    foreach (ushort q; 0 .. NUM_QUEUES)
        threads[q].join();
    foreach (ushort q; 0 .. NUM_QUEUES)
        assert(wargs[q].passed);
    assert(currentThreadPosixShard() == -1);
}

// Test 7c: auto-assignment and SO_REUSEPORT bridge entry [Ticket b121c32b13]
// ---------------------------------------------------------------------------

@("sharding: unbound creates round-robin, explicit binding wins, REUSEPORT accepts")
@system unittest
{
    auto set = allocInit!(ShardSet!NUM_QUEUES)();
    scope (exit)
        freePtr(set);
    auto cfg = defaultGuestCfg();
    assert((*set).init(NUM_QUEUES, cfg));
    static immutable flushes = [
        &flushShard0, &flushShard1, &flushShard2, &flushShard3,
    ];
    assert(set.registerAllWithBridge(flushes[], &recordWake, null));
    scope (exit)
        resetPosixBridge();

    assert(currentThreadPosixShard() == -1);

    // Explicit binding beats auto-assignment.
    assert(bindThreadToPosixShard(2));
    int bound = bridgeCreate(2); // SOCK_DGRAM
    assert(bound >= 0 && posixShardForFd(bound) == 2);
    assert(bridgeSetReusePort(bound, true));
    assert(bridgeSetReusePort(bound, false));
    assert(bridgeClose(bound, 50) == 0);
    assert(bindThreadToPosixShard(-1));
    // The reused fd no longer exists: the call must fail.
    assert(!bridgeSetReusePort(bound, true));

    // Unbound creates spread round-robin: eight creates give each of
    // the four shards exactly two listeners.
    int[8] fds;
    ushort[NUM_QUEUES] hits;
    foreach (ref f; fds)
    {
        f = bridgeCreate(2);
        assert(f >= 0);
        immutable int s = posixShardForFd(f);
        assert(s >= 0 && s < NUM_QUEUES);
        hits[s] += 1;
    }
    foreach (h; hits)
        assert(h == 2);
    foreach (f; fds)
        assert(bridgeClose(f, 50) == 0);
}

// ---------------------------------------------------------------------------
// Test 8: TSan per-shard PolicyState ownership and packet classification
// ---------------------------------------------------------------------------

private struct PolicyWorkerArgs
{
    SocketShard* shard;
    NetdevQueueT!32* queue;
    PolicyState* policy;
    int udpFd;
    bool passed;
}

private class PolicyWorkerThread : Thread
{
    PolicyWorkerArgs* arg;

    this(PolicyWorkerArgs* a)
    {
        super(&run, 128 * 1024 * 1024);
        arg = a;
    }

    private void run()
    {
        ulong nowMs = 10;
        if (arg.shard.drainQueueRx(*arg.queue, nowMs) != 0)
            return;
        if (arg.shard.flushQueueTx(*arg.queue) != 0)
            return;

        if (arg.policy.stats.tokenValid != 1)
            return;
        if (arg.policy.stats.verdictCounts[ClassifyVerdict.drop] != 1)
            return;

        ubyte[64] rxBuf;
        size_t n;
        ubyte[4] srcIp;
        ushort srcPort;
        if (arg.shard.table.recvFrom(arg.udpFd, rxBuf[], n, srcIp, srcPort) != SocketError.ok)
            return;
        if (n != UDP_TOKEN_LEN + 2 || rxBuf[UDP_TOKEN_LEN .. UDP_TOKEN_LEN + 2] != "ok")
            return;
        if (arg.shard.table.recvFrom(arg.udpFd, rxBuf[], n, srcIp,
                srcPort) != SocketError.wouldBlock)
            return;

        arg.passed = true;
    }
}

@("sharding: per-shard PolicyState clones isolate multi-queue classification under TSan")
@system unittest
{
    auto nic = allocInit!MockQueueNic();
    scope (exit)
        freePtr(nic);
    UkNetdevOps ops = makeMockNicOps(*nic);
    auto shim = allocInit!NetdevShim();
    scope (exit)
        freePtr(shim);
    shim.setDriver(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert((*shim).init(64, 64, NUM_QUEUES, NUM_QUEUES));
    assert(shim.start());

    static struct QueueArray
    {
        NetdevQueueT!32[NUM_QUEUES] items;
    }

    auto queuesPtr = allocInit!QueueArray();
    scope (exit)
        freePtr(queuesPtr);
    auto queues = queuesPtr.items[];

    auto tpl = allocInit!PolicyState();
    scope (exit)
        freePtr(tpl);
    tpl.udpTokenEnabled = true;
    tpl.requireUdpToken = true;
    static immutable ubyte[16] tokenKey = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb,
        0xdc, 0xed, 0xfe, 0x0f,
    ];
    tpl.installKey(1, tokenKey);
    tpl.configureBucket(ClassifyVerdict.normal, 100, 100, 0);

    // Multi-queue bindQueue without per-queue policy stays null despite shim policy.
    shim.attachPolicy(tpl);
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        assert(shim.bindQueue(q, queues[q]));
        assert(queues[q].activePolicy() is null);
    }

    auto set = allocInit!(ShardSet!NUM_QUEUES)();
    scope (exit)
        freePtr(set);
    auto cfg = defaultGuestCfg();
    assert((*set).init(NUM_QUEUES, cfg));
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        set.shard(q).stack.arp.update(PEER_IP, PEER_MAC, 1);
        set.shard(q).stack.arp.update(GUEST_IP, GUEST_MAC, 1);
    }
    int[NUM_QUEUES] udpFds;
    int[NUM_QUEUES] tcpListenFds;
    setupEchoListeners(*set, udpFds, tcpListenFds);

    PolicyState*[NUM_QUEUES] pols;
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        pols[q] = allocInit!PolicyState();
        pols[q].copyConfigFrom(*tpl);
    }
    scope (exit)
    {
        foreach (ushort q; 0 .. NUM_QUEUES)
            freePtr(pols[q]);
    }

    // Reject aliased PolicyState pointers in both NetdevShim and ShardSet.
    assert(shim.bindQueuePolicy(0, pols[0]));
    assert(!shim.bindQueuePolicy(1, pols[0]));
    PolicyState*[NUM_QUEUES] aliasedPols = [pols[0], pols[0], pols[2], pols[3]];
    assert(!set.attachPerShardPolicies(aliasedPols[]));

    assert(set.attachPerShardPolicies(pols[], queues));
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        assert(queues[q].activePolicy() == pols[q]);
        assert(set.shard(q).activePolicy() == pols[q]);
    }

    // Find one UDP source port per shard and inject one valid token + one flood packet.
    ushort[NUM_QUEUES] udpPorts;
    ushort cand = 50000;
    size_t found = 0;
    while (found < NUM_QUEUES && cand < 60000)
    {
        auto tup = FlowTuple.fromBytes(GUEST_IP, ECHO_PORT, PEER_IP, cand, IPPROTO_UDP);
        immutable ushort q = shardForTuple(tup, NUM_QUEUES);
        if (udpPorts[q] == 0)
        {
            udpPorts[q] = cand;
            found += 1;
        }
        cand += 1;
    }
    assert(found == NUM_QUEUES);

    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        auto tokTuple = FlowTuple.fromBytes(GUEST_IP, ECHO_PORT, PEER_IP,
                udpPorts[q], IPPROTO_UDP);
        ubyte[UDP_TOKEN_LEN + 2] tokPayload;
        assert(writeUdpToken(tokPayload[0 .. UDP_TOKEN_LEN], tokTuple,
                ClassifyVerdict.normal, 1, 0, tokenKey));
        tokPayload[UDP_TOKEN_LEN] = 'o';
        tokPayload[UDP_TOKEN_LEN + 1] = 'k';

        ubyte[256] frame;
        immutable size_t goodLen = buildUdpWire(GUEST_MAC, PEER_MAC, PEER_IP,
                GUEST_IP, udpPorts[q], ECHO_PORT, tokPayload[], frame[]);
        assert(nic.rxWire[q].push(frame[0 .. goodLen], 0, 0));

        static immutable ubyte[4] badPayload = ['j', 'u', 'n', 'k'];
        immutable size_t badLen = buildUdpWire(GUEST_MAC, PEER_MAC, PEER_IP,
                GUEST_IP, udpPorts[q], ECHO_PORT, badPayload[], frame[]);
        assert(nic.rxWire[q].push(frame[0 .. badLen], 0, 0));
    }

    PolicyWorkerArgs[NUM_QUEUES] wargs;
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        wargs[q].shard = &set.shard(q);
        wargs[q].queue = &queues[q];
        wargs[q].policy = pols[q];
        wargs[q].udpFd = udpFds[q];
        wargs[q].passed = false;
    }

    Thread[NUM_QUEUES] threads;
    foreach (ushort q; 0 .. NUM_QUEUES)
    {
        threads[q] = new PolicyWorkerThread(&wargs[q]);
        threads[q].start();
    }
    foreach (ushort q; 0 .. NUM_QUEUES)
        threads[q].join();
    foreach (ushort q; 0 .. NUM_QUEUES)
        assert(wargs[q].passed);

    assert(tpl.stats.tokenValid == 0);
    shim.stop();
}

// ---------------------------------------------------------------------------
// TX backpressure hold and retry (ticket 85f7fd8cdb)
// ---------------------------------------------------------------------------

/// Duck-typed queue that can refuse staging to simulate transient TX
/// ring saturation.
private struct BackpressureQueue
{
@safe @nogc nothrow:
    ushort qid;
    bool failStage;
    size_t pollCalls;
    size_t staged;

    ushort queueId() const pure
    {
        return qid;
    }

    bool hasIoError() const pure
    {
        return false;
    }

    void pollRx(size_t maxBurst)
    {
        pollCalls += 1;
    }

    bool recvPacket(ubyte[] buf, out size_t len, out ulong tsNs)
    {
        return false;
    }

    bool stageTxBatched(const(ubyte)[] pkt, const bool csumSeed = false)
    {
        if (failStage)
            return false;
        staged += 1;
        return true;
    }

    bool recvPacketChecked(ubyte[] buf, out size_t len, out ulong tsNs, out bool hwCsumValid)
    {
        hwCsumValid = false;
        return recvPacket(buf, len, tsNs);
    }

    size_t flushAllTx()
    {
        return 0;
    }
}

@("backpressure: a held TX frame retries on the next pump and never aborts")
unittest
{
    auto shard = allocInit!SocketShard();
    scope (exit)
        freePtr(shard);
    auto cfg = defaultGuestCfg();
    assert((*shard).init(0, 1, cfg));

    BackpressureQueue q;
    q.qid = 0;
    foreach (ref b; shard.txBuf[0 .. 10])
        b = 0xAA; // one synthetic staged frame

    // Saturated queue: the frame stays held on the shard.
    q.failStage = true;
    assert(!shard.stageTxOrHold(q, 10));
    assert(shard.txHoldLen == 10);

    // The pump drains, retries, and parks: RX stays closed and the
    // result stays 0, never the old -4 abort.
    assert(shard.pumpQueue(q, 100) == 0);
    assert(q.pollCalls == 0 && shard.txHoldLen == 10);

    // Timer ticks keep their turn behind the held frame.
    assert(shard.tickShardTimers(q, 500) == 0);
    assert(shard.txHoldLen == 10);

    // Queue recovers: the retry stages the frame and the pump resumes.
    q.failStage = false;
    assert(shard.pumpQueue(q, 101) == 0);
    assert(shard.txHoldLen == 0 && q.staged == 1 && q.pollCalls == 1);

    // Zero-length staging is an always-successful no-op.
    assert(shard.stageTxOrHold(q, 0));
}
