/// NetDevice queue adapter for SocketShardT and FfmShardOpsT.
///
/// Wraps a Linux NetDevice (TAP, AF_PACKET raw socket, or loopback pair)
/// behind the duck-typed queue contract used by SocketShardT.pumpQueue and
/// FfmShardOpsT. Fixed rings batch RX reads and TX writes with zero heap
/// allocation on the packet path.
module netkraft.plat.host.fd_queue;

import netkraft.plat.host.device : DeviceKind, NetDevice;
import netkraft.plat.host.raw_rx : repairDeferredChecksum;
import netkraft.plat.host.time : monotonicNs;
import netkraft.plat.host.tuntap : readFrame, writeFrame;

@safe @nogc nothrow:

/// Default number of slots in the RX and TX rings (power of two).
enum size_t FD_QUEUE_RING_CAP = 64;

/// Maximum Ethernet frame size held in one ring slot.
enum size_t FD_QUEUE_FRAME_MAX = 2048;

/// Callback invoked by pollRxDirect for each read frame.
alias RxDirectSink = bool function(void* ctx, const(ubyte)[] frame, ulong tsNs, bool hwCsumValid) @trusted @nogc nothrow;

/// Optional monotonic nanosecond clock source.
alias ClockNsFn = ulong function() @safe @nogc nothrow;

/// Fixed-capacity queue adapter over one NetDevice.
struct FdQueueT(size_t Capacity = FD_QUEUE_RING_CAP)
{
    static assert(Capacity >= 2 && (Capacity & (Capacity - 1)) == 0,
            "FdQueueT Capacity must be a power of two >= 2.");

@safe @nogc nothrow:
    private enum size_t MASK = Capacity - 1;

    private NetDevice* dev_;
    private ushort qid_;
    private bool ioErr_;
    private ClockNsFn clockNsFn_;

    private ubyte[FD_QUEUE_FRAME_MAX][Capacity] rxBufs_;
    private size_t[Capacity] rxLens_;
    private ulong[Capacity] rxTsNs_;
    private size_t rxHead_;
    private size_t rxTail_;

    private ubyte[FD_QUEUE_FRAME_MAX][Capacity] txBufs_;
    private size_t[Capacity] txLens_;
    private size_t txHead_;
    private size_t txTail_;

    private ubyte[FD_QUEUE_FRAME_MAX] directBuf_;

    /// Attaches device as queue id. Pass clockFn to override monotonicNs.
    bool init(NetDevice* device, ushort id = 0, ClockNsFn clockFn = null)
    {
        if (device is null || device.rxFd < 0 || device.txFd < 0)
            return false;
        dev_ = device;
        qid_ = id;
        ioErr_ = false;
        clockNsFn_ = clockFn !is null ? clockFn : &monotonicNs;
        rxHead_ = 0;
        rxTail_ = 0;
        txHead_ = 0;
        txTail_ = 0;
        return true;
    }

    /// Returns the queue identifier owned by this adapter.
    ushort queueId() const pure
    {
        return qid_;
    }

    /// Returns the underlying RX descriptor, or -1 when unbound.
    int rxFd() const pure
    {
        return dev_ !is null ? dev_.rxFd : -1;
    }

    /// Returns the underlying TX descriptor, or -1 when unbound.
    int txFd() const pure
    {
        return dev_ !is null ? dev_.txFd : -1;
    }

    /// Returns true after a hard read error latched on the device.
    bool hasIoError() const pure
    {
        return ioErr_;
    }

    /// TAP and raw packet sockets perform no hardware checksum offload.
    bool supportsChecksumOffload() const pure
    {
        return false;
    }

    /// TAP and raw packet sockets perform no hardware segment offload.
    bool supportsSegmentOffload() const pure
    {
        return false;
    }

    /// Returns the number of unread frames currently held in the RX ring.
    size_t rxPending() const pure
    {
        return rxTail_ - rxHead_;
    }

    /// Returns the number of staged frames waiting for flushAllTx().
    size_t txPending() const pure
    {
        return txTail_ - txHead_;
    }

    /// Reads up to maxBurst frames from the device into the RX ring.
    /// Stops cleanly on EAGAIN (0) and latches ioErr on a hard error (-1).
    size_t pollRx(size_t maxBurst = 32)
    {
        if (dev_ is null || dev_.rxFd < 0 || ioErr_)
            return 0;
        size_t count = 0;
        while (count < maxBurst && (rxTail_ - rxHead_) < Capacity)
        {
            immutable size_t slot = rxTail_ & MASK;
            immutable ptrdiff_t n = readFrame(dev_.rxFd, rxBufs_[slot][]);
            if (n == 0)
                break;
            if (n < 0)
            {
                ioErr_ = true;
                break;
            }
            if (dev_.kind == DeviceKind.raw)
                repairDeferredChecksum(rxBufs_[slot][0 .. cast(size_t) n]); // [Ticket 5e6d6ed0e7]
            rxLens_[slot] = cast(size_t) n;
            rxTsNs_[slot] = clockNsFn_ !is null ? clockNsFn_() : 0;
            rxTail_ += 1;
            count += 1;
        }
        return count;
    }

    /// Reads up to maxBurst frames directly into scratch storage and calls sink.
    /// Avoids copying through the RX ring. Stops early when sink returns false.
    size_t pollRxDirect(RxDirectSink sink, void* ctx, size_t maxBurst = 32) @trusted
    {
        if (dev_ is null || dev_.rxFd < 0 || sink is null || ioErr_)
            return 0;
        size_t count = 0;
        while (count < maxBurst)
        {
            immutable ptrdiff_t n = readFrame(dev_.rxFd, directBuf_[]);
            if (n == 0)
                break;
            if (n < 0)
            {
                ioErr_ = true;
                break;
            }
            if (dev_.kind == DeviceKind.raw)
                repairDeferredChecksum(directBuf_[0 .. cast(size_t) n]); // [Ticket 5e6d6ed0e7]
            immutable ulong tsNs = clockNsFn_ !is null ? clockNsFn_() : 0;
            count += 1;
            if (!sink(ctx, directBuf_[0 .. cast(size_t) n], tsNs, false))
                break;
        }
        return count;
    }

    /// Pops one buffered RX frame into dst. Reports hwCsumValid = false.
    bool recvPacketChecked(ubyte[] dst, out size_t len, out ulong tsNs, out bool hwCsumValid)
    {
        len = 0;
        tsNs = 0;
        hwCsumValid = false;
        if (rxHead_ == rxTail_)
            return false;
        immutable size_t slot = rxHead_ & MASK;
        immutable size_t n = rxLens_[slot];
        if (dst.length < n)
            return false;
        dst[0 .. n] = rxBufs_[slot][0 .. n];
        len = n;
        tsNs = rxTsNs_[slot];
        hwCsumValid = false;
        rxHead_ += 1;
        return true;
    }

    /// Stages one Ethernet frame in the TX ring. Returns false when full or oversized.
    bool stageTxBatched(const(ubyte)[] frame, const bool csumSeed = false)
    {
        if (dev_ is null || frame.length == 0 || frame.length > FD_QUEUE_FRAME_MAX)
            return false;
        if ((txTail_ - txHead_) >= Capacity)
            return false;
        immutable size_t slot = txTail_ & MASK;
        txBufs_[slot][0 .. frame.length] = frame[];
        txLens_[slot] = frame.length;
        txTail_ += 1;
        return true;
    }

    /// Writes staged TX frames to the device. Stops on write failure so the
    /// unsent frame remains at the ring head for retry on the next pass.
    size_t flushAllTx()
    {
        if (dev_ is null || dev_.txFd < 0)
            return 0;
        size_t flushed = 0;
        while (txHead_ < txTail_)
        {
            immutable size_t slot = txHead_ & MASK;
            immutable size_t n = txLens_[slot];
            if (!writeFrame(dev_.txFd, txBufs_[slot][0 .. n]))
                break;
            txHead_ += 1;
            flushed += 1;
        }
        return flushed;
    }
}

/// Default NetDevice queue adapter with 64-slot RX and TX rings.
alias FdQueue = FdQueueT!FD_QUEUE_RING_CAP;

version (unittest)
{
    import core.stdc.stdlib : free, malloc;
    import core.stdc.string : memset;
    import netkraft.ffm.abi : FfmShardOpsT, ipv4ToBe;
    import netkraft.meta.config : TestLimits;
    import netkraft.net.ipv4.dispatch : Ipv4Config;
    import netkraft.net.wire.checksum : internetChecksum, tcpChecksum;
    import netkraft.net.wire.endian : writeU16BE;
    import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPPROTO_TCP, IPV4_HLEN_MIN, Ipv4Header, TCP_ACK,
        TCP_HLEN_MIN, TCP_PSH, TCP_SYN, TcpHeader, parseTcpHeader,
        writeEthHeader, writeIpv4Header, writeTcpHeader;
    import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;
    import netkraft.plat.host.device : DeviceKind, openLoopback;
    import netkraft.posix.shard : SocketShardT;

    private ulong g_fakeClockNs = 10_000_000UL;

    private ulong fakeClockNs() @trusted @nogc nothrow
    {
        return g_fakeClockNs;
    }

    private struct DirectCapture
    {
        size_t count;
        size_t lastLen;
        ubyte[64] last;
        bool stopAfterFirst;
    }

    private bool captureSink(void* ctx, const(ubyte)[] frame, ulong tsNs, bool hwCsumValid) @trusted @nogc nothrow
    {
        auto cap = cast(DirectCapture*) ctx;
        assert(!hwCsumValid);
        assert(tsNs == g_fakeClockNs);
        cap.count += 1;
        cap.lastLen = frame.length;
        if (frame.length <= cap.last.length)
            cap.last[0 .. frame.length] = frame[];
        return !cap.stopAfterFirst;
    }

    private size_t buildTestTcpFrame(const ref ubyte[6] dstMac,
            const ref ubyte[6] srcMac, const ref ubyte[4] srcIp, const ref ubyte[4] dstIp,
            ushort srcPort, ushort dstPort, uint seq, uint ack, ubyte flags,
            ushort window, const(ubyte)[] payload, ubyte[] frame) pure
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

    @("FdQueue: loopback roundtrip, pollRxDirect, and ring backpressure")
    @trusted unittest
    {
        NetDevice dev;
        assert(dev.openLoopback());
        scope (exit)
            dev.close();

        alias SmallQ = FdQueueT!4;
        auto q = cast(SmallQ*) malloc(SmallQ.sizeof);
        assert(q !is null);
        scope (exit)
            free(q);
        memset(q, 0, SmallQ.sizeof);

        assert((*q).init(&dev, 2, &fakeClockNs));
        assert(q.queueId() == 2);
        assert(q.rxFd() == dev.rxFd && q.txFd() == dev.txFd);
        assert(!q.hasIoError());
        assert(!q.supportsChecksumOffload() && !q.supportsSegmentOffload());

        static immutable ubyte[5] f1 = [1, 2, 3, 4, 5];
        static immutable ubyte[4] f2 = [9, 8, 7, 6];
        assert(!q.stageTxBatched(null));
        assert(q.stageTxBatched(f1[]));
        assert(q.stageTxBatched(f2[]));
        assert(q.stageTxBatched(f1[]));
        assert(q.stageTxBatched(f2[]));
        assert(q.txPending() == 4);
        assert(!q.stageTxBatched(f1[])); // ring full

        assert(q.flushAllTx() == 4);
        assert(q.txPending() == 0);
        assert(q.stageTxBatched(f1[])); // room freed after flush
        assert(q.flushAllTx() == 1);

        // Drain 2 frames through pollRxDirect (stop after first, then read second).
        DirectCapture cap;
        cap.stopAfterFirst = true;
        assert(q.pollRxDirect(&captureSink, &cap, 4) == 1);
        assert(cap.count == 1 && cap.lastLen == f1.length && cap.last[0 .. f1.length] == f1[]);

        cap.stopAfterFirst = false;
        assert(q.pollRxDirect(&captureSink, &cap, 1) == 1);
        assert(cap.count == 2 && cap.lastLen == f2.length && cap.last[0 .. f2.length] == f2[]);

        // Drain remaining 3 frames through pollRx + recvPacketChecked.
        assert(q.pollRx(8) == 3);
        assert(q.rxPending() == 3);
        ubyte[64] outBuf;
        size_t outLen;
        ulong tsNs;
        bool hwCsum;
        assert(q.recvPacketChecked(outBuf[], outLen, tsNs, hwCsum));
        assert(outLen == f1.length && outBuf[0 .. outLen] == f1[] && tsNs == g_fakeClockNs
                && !hwCsum);
        assert(q.recvPacketChecked(outBuf[], outLen, tsNs, hwCsum));
        assert(outLen == f2.length && outBuf[0 .. outLen] == f2[]);
        assert(q.recvPacketChecked(outBuf[], outLen, tsNs, hwCsum));
        assert(outLen == f1.length && outBuf[0 .. outLen] == f1[]);
        assert(!q.recvPacketChecked(outBuf[], outLen, tsNs, hwCsum));
    }

    @("FdQueue: integrates with SocketShardT.pumpQueue and FfmShardOpsT")
    @trusted unittest
    {
        static immutable ubyte[4] GUEST_IP = [10, 88, 0, 2];
        static immutable ubyte[4] PEER_IP = [10, 88, 0, 1];
        static immutable ubyte[4] NETMASK = [255, 255, 255, 0];
        static immutable ubyte[6] GUEST_MAC = [
            0x02, 0x00, 0x00, 0x00, 0x00, 0x02
        ];
        static immutable ubyte[6] PEER_MAC = [
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01
        ];

        import core.sys.posix.sys.socket : AF_UNIX, SOCK_DGRAM, socketpair;
        import netkraft.plat.host.tuntap : setNonBlocking;

        int[2] sv = [-1, -1];
        assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
        assert(setNonBlocking(sv[0]) && setNonBlocking(sv[1]));

        NetDevice dev;
        dev.rxFd = sv[0];
        dev.txFd = sv[0];
        dev.kind = DeviceKind.loopback;
        scope (exit)
            dev.close();

        // Peer owns the opposite socketpair end for full-duplex frame exchange.
        NetDevice peerDev;
        peerDev.rxFd = sv[1];
        peerDev.txFd = sv[1];
        peerDev.kind = DeviceKind.loopback;
        scope (exit)
            peerDev.close();

        alias Ops = FfmShardOpsT!TestLimits;
        auto sh = cast(SocketShardT!TestLimits*) malloc(SocketShardT!TestLimits.sizeof);
        assert(sh !is null);
        scope (exit)
            free(sh);
        memset(sh, 0, SocketShardT!TestLimits.sizeof);

        auto q = cast(FdQueue*) malloc(FdQueue.sizeof);
        assert(q !is null);
        scope (exit)
            free(q);
        memset(q, 0, FdQueue.sizeof);

        assert((*q).init(&dev, 0, &fakeClockNs));

        Ipv4Config cfg;
        cfg.localIp = GUEST_IP;
        cfg.netmask = NETMASK;
        cfg.gateway = PEER_IP;
        cfg.localMac = GUEST_MAC;
        assert((*sh).init(0, 1, cfg));
        sh.stack.arp.update(PEER_IP, PEER_MAC, 1);

        immutable int lfd = Ops.socketTcp(*sh);
        assert(lfd >= 0);
        assert(Ops.bind(*sh, lfd, ipv4ToBe(GUEST_IP), 4000) == 0);
        assert(Ops.listen(*sh, lfd, 4) == 0);

        // Peer sends SYN onto dev.rxFd via peerDev.txFd.
        ubyte[256] wire;
        size_t n = buildTestTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP,
                51001, 4000, 1000, 0, TCP_SYN, 4096, null, wire[]);
        assert(n > 0 && writeFrame(peerDev.txFd, wire[0 .. n]));

        assert(sh.pumpQueue(*q, 10) == 0);

        // Server emits SYN-ACK into dev.txFd, readable on peerDev.rxFd.
        ubyte[256] reply;
        immutable ptrdiff_t synAckLen = readFrame(peerDev.rxFd, reply[]);
        assert(synAckLen >= cast(ptrdiff_t)(ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN));
        PacketSlice ps = PacketSlice(reply[ETH_HLEN + IPV4_HLEN_MIN .. cast(size_t) synAckLen]);
        TcpHeader synAck;
        assert(parseTcpHeader(ps, synAck) && synAck.isSyn() && synAck.isAck());
        immutable uint srvIsn = synAck.seqNum();

        // Complete handshake and send payload.
        n = buildTestTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 51001,
                4000, 1001, srvIsn + 1, TCP_ACK, 4096, null, wire[]);
        assert(n > 0 && writeFrame(peerDev.txFd, wire[0 .. n]));
        static immutable ubyte[5] hello = ['H', 'E', 'L', 'L', 'O'];
        n = buildTestTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 51001,
                4000, 1001, srvIsn + 1, cast(ubyte)(TCP_ACK | TCP_PSH), 4096, hello[], wire[]);
        assert(n > 0 && writeFrame(peerDev.txFd, wire[0 .. n]));
        assert(sh.pumpQueue(*q, 11) == 0);

        uint peerIpBe;
        int peerPort;
        immutable int cfd = Ops.accept(*sh, lfd, &peerIpBe, &peerPort);
        assert(cfd >= 0 && peerIpBe == ipv4ToBe(PEER_IP) && peerPort == 51001);

        ubyte[16] rxBuf;
        assert(Ops.recv(*sh, cfd, rxBuf.ptr, rxBuf.length) == 5);
        assert(rxBuf[0 .. 5] == hello[]);

        static immutable ubyte[2] ok = ['O', 'K'];
        assert(Ops.send(*sh, *q, cfd, ok.ptr, ok.length, 12, 1) == 2);
        assert(Ops.close(*sh, *q, cfd, 13) == 0);
    }
}
