/// Unikraft uknetdev driver shims and ring-buffered packet I/O.
module plat.unikraft.netdev;

import plat.unikraft.alloc : UkAllocator;
import plat.unikraft.clock : PlatformClock;
import plat.unikraft.ring : PacketRing, DEFAULT_RING_CAPACITY, MAX_PACKET_LEN;

@safe @nogc nothrow:

/// Status codes matching Unikraft uk_netdev return conventions.
enum NetdevStatus : int
{
    ok = 0,
    more = 1,
    errIo = -5,
    errAgain = -11,
    errNomem = -12,
    errInvalid = -22,
}

/// Bitmask flags for uk_netdev_rx_one / uk_netdev_tx_one status.
enum uint UK_NETDEV_STATUS_SUCCESS = 1 << 0;
enum uint UK_NETDEV_STATUS_MORE = 1 << 1;

/// C-ABI Ethernet hardware address.
struct UkHwAddr
{
    ubyte[6] addrBytes;
}

/// C-ABI Unikraft network buffer descriptor.
struct UkNetbuf
{
    void* data;
    size_t len;
    void* buf;
    size_t buflen;
    ushort flags;
}

/// C-ABI device capability information.
struct UkNetdevInfo
{
    ushort maxRxQueues;
    ushort maxTxQueues;
    uint maxMtu;
    ushort nbEncapTx;
    ushort nbEncapRx;
    uint features;
}

/// C-ABI device configuration.
struct UkNetdevConf
{
    ushort nbRxQueues;
    ushort nbTxQueues;
    ushort lro;
}

/// C-ABI RX queue configuration.
struct UkNetdevRxqConf
{
    void* a;
    ushort nbDesc;
    void* callback;
    void* callbackCookie;
}

/// C-ABI TX queue configuration.
struct UkNetdevTxqConf
{
    void* a;
    ushort nbDesc;
}

/// Function pointer table for uknetdev driver operations.
struct UkNetdevOps
{
@system @nogc nothrow:
    void* devHandle;
    int function(void* dev, UkNetdevInfo* info) infoGetFn;
    int function(void* dev, const(UkNetdevConf)* conf) configureFn;
    int function(void* dev, ushort qid, ushort nbDesc, UkNetdevRxqConf* conf) rxqConfigureFn;
    int function(void* dev, ushort qid, ushort nbDesc, UkNetdevTxqConf* conf) txqConfigureFn;
    int function(void* dev) startFn;
    int function(void* dev) stopFn;
    const(UkHwAddr)* function(void* dev) hwaddrGetFn;
    ushort function(void* dev) mtuGetFn;
    int function(void* dev, ushort qid, UkNetbuf** pkt) rxOneFn;
    int function(void* dev, ushort qid, UkNetbuf* pkt) txOneFn;
    UkNetbuf* function(void* dev, size_t len, ushort headroom) allocNetbufFn;
    void function(void* dev, UkNetbuf* pkt) freeNetbufFn;
}

version (Unikraft)
{
    struct UkNetdevRaw;

    extern (C) @nogc nothrow
    {
        UkNetdevRaw* uk_netdev_get(uint id);
        void uk_netdev_info_get(UkNetdevRaw* dev, UkNetdevInfo* info);
        int uk_netdev_configure(UkNetdevRaw* dev, const(UkNetdevConf)* conf);
        int uk_netdev_rxq_configure(UkNetdevRaw* dev, ushort qid, ushort nbDesc, UkNetdevRxqConf* conf);
        int uk_netdev_txq_configure(UkNetdevRaw* dev, ushort qid, ushort nbDesc, UkNetdevTxqConf* conf);
        int uk_netdev_start(UkNetdevRaw* dev);
        const(UkHwAddr)* uk_netdev_hwaddr_get(UkNetdevRaw* dev);
        ushort uk_netdev_mtu_get(UkNetdevRaw* dev);
        int uk_netdev_rx_one(UkNetdevRaw* dev, ushort qid, UkNetbuf** pkt);
        int uk_netdev_tx_one(UkNetdevRaw* dev, ushort qid, UkNetbuf* pkt);
        UkNetbuf* uk_netbuf_alloc_buf(void* a, size_t buflen, size_t headroom, size_t privsize, void* dtor);
        void uk_netbuf_free_single(UkNetbuf* m);
    }

    private int ukInfoGet(void* dev, UkNetdevInfo* info) @system @nogc nothrow
    {
        uk_netdev_info_get(cast(UkNetdevRaw*) dev, info);
        return 0;
    }

    private int ukConfigure(void* dev, const(UkNetdevConf)* conf) @system @nogc nothrow
    {
        return uk_netdev_configure(cast(UkNetdevRaw*) dev, conf);
    }

    private int ukRxqConfigure(void* dev, ushort qid, ushort nbDesc, UkNetdevRxqConf* conf) @system @nogc nothrow
    {
        return uk_netdev_rxq_configure(cast(UkNetdevRaw*) dev, qid, nbDesc, conf);
    }

    private int ukTxqConfigure(void* dev, ushort qid, ushort nbDesc, UkNetdevTxqConf* conf) @system @nogc nothrow
    {
        return uk_netdev_txq_configure(cast(UkNetdevRaw*) dev, qid, nbDesc, conf);
    }

    private int ukStart(void* dev) @system @nogc nothrow
    {
        return uk_netdev_start(cast(UkNetdevRaw*) dev);
    }

    private const(UkHwAddr)* ukHwaddrGet(void* dev) @system @nogc nothrow
    {
        return uk_netdev_hwaddr_get(cast(UkNetdevRaw*) dev);
    }

    private ushort ukMtuGet(void* dev) @system @nogc nothrow
    {
        return uk_netdev_mtu_get(cast(UkNetdevRaw*) dev);
    }

    private int ukRxOne(void* dev, ushort qid, UkNetbuf** pkt) @system @nogc nothrow
    {
        return uk_netdev_rx_one(cast(UkNetdevRaw*) dev, qid, pkt);
    }

    private int ukTxOne(void* dev, ushort qid, UkNetbuf* pkt) @system @nogc nothrow
    {
        return uk_netdev_tx_one(cast(UkNetdevRaw*) dev, qid, pkt);
    }

    private void ukFreeNetbuf(void* dev, UkNetbuf* pkt) @system @nogc nothrow
    {
        if (pkt !is null)
            uk_netbuf_free_single(pkt);
    }

    /// Binds a Unikraft uk_netdev device by index.
    bool bindUnikraftNetdev(uint devId, out UkNetdevOps ops) @trusted
    {
        UkNetdevRaw* raw = uk_netdev_get(devId);
        if (raw is null)
            return false;
        ops.devHandle = cast(void*) raw;
        ops.infoGetFn = &ukInfoGet;
        ops.configureFn = &ukConfigure;
        ops.rxqConfigureFn = &ukRxqConfigure;
        ops.txqConfigureFn = &ukTxqConfigure;
        ops.startFn = &ukStart;
        ops.stopFn = null;
        ops.hwaddrGetFn = &ukHwaddrGet;
        ops.mtuGetFn = &ukMtuGet;
        ops.rxOneFn = &ukRxOne;
        ops.txOneFn = &ukTxOne;
        ops.allocNetbufFn = null;
        ops.freeNetbufFn = &ukFreeNetbuf;
        return true;
    }
}

/// Safe driver shim isolating raw pointers and staging packets in ring buffers.
struct NetdevShim
{
@safe @nogc nothrow:
    private UkNetdevOps ops;
    private UkAllocator alloc;
    private PlatformClock clock;
    private PacketRing!DEFAULT_RING_CAPACITY rxRing;
    private PacketRing!DEFAULT_RING_CAPACITY txRing;
    private UkNetdevInfo devInfo;
    private ubyte[6] cachedMac;
    private ushort cachedMtu = 1500;
    private bool initialized;
    private bool started;

    /// Creates a shim from driver ops, allocator, and platform clock.
    static NetdevShim create(UkNetdevOps driverOps, UkAllocator allocator, PlatformClock clk) @trusted
    {
        NetdevShim shim;
        shim.ops = driverOps;
        shim.alloc = allocator;
        shim.clock = clk;
        return shim;
    }

    /// Configures device queues and caches MAC address and MTU.
    bool init(ushort rxDesc = 64, ushort txDesc = 64) @trusted
    {
        if (ops.devHandle is null || ops.configureFn is null)
            return false;

        if (ops.infoGetFn !is null)
        {
            if (ops.infoGetFn(ops.devHandle, &devInfo) < 0)
                return false;
        }

        UkNetdevConf conf;
        conf.nbRxQueues = 1;
        conf.nbTxQueues = 1;
        conf.lro = 0;
        if (ops.configureFn(ops.devHandle, &conf) < 0)
            return false;

        if (ops.rxqConfigureFn !is null)
        {
            UkNetdevRxqConf rxConf;
            rxConf.a = alloc.rawHandle();
            rxConf.nbDesc = rxDesc;
            if (ops.rxqConfigureFn(ops.devHandle, 0, rxDesc, &rxConf) < 0)
                return false;
        }

        if (ops.txqConfigureFn !is null)
        {
            UkNetdevTxqConf txConf;
            txConf.a = alloc.rawHandle();
            txConf.nbDesc = txDesc;
            if (ops.txqConfigureFn(ops.devHandle, 0, txDesc, &txConf) < 0)
                return false;
        }

        if (ops.hwaddrGetFn !is null)
        {
            const(UkHwAddr)* hw = ops.hwaddrGetFn(ops.devHandle);
            if (hw !is null)
                cachedMac[] = hw.addrBytes[];
        }

        if (ops.mtuGetFn !is null)
        {
            ushort m = ops.mtuGetFn(ops.devHandle);
            if (m > 0)
                cachedMtu = m;
        }

        initialized = true;
        return true;
    }

    /// Starts the underlying network device.
    bool start() @trusted
    {
        if (!initialized)
            return false;
        if (ops.startFn !is null)
        {
            if (ops.startFn(ops.devHandle) < 0)
                return false;
        }
        started = true;
        return true;
    }

    /// Stops the network device and resets staging rings.
    void stop() @trusted
    {
        if (started && ops.stopFn !is null)
            ops.stopFn(ops.devHandle);
        started = false;
        rxRing.reset();
        txRing.reset();
    }

    /// Returns true when the device is active.
    bool isStarted() const
    {
        return started;
    }

    /// Returns the device Ethernet MAC address.
    ubyte[6] macAddress() const
    {
        return cachedMac;
    }

    /// Returns the configured device MTU.
    ushort mtu() const
    {
        return cachedMtu;
    }

    /// Returns the number of received packets waiting in the RX ring.
    size_t rxPending() const
    {
        return rxRing.count();
    }

    /// Returns the number of outgoing packets waiting in the TX ring.
    size_t txPending() const
    {
        return txRing.count();
    }

    /// Polls up to maxBurst packets from the driver into the RX ring.
    size_t pollRx(size_t maxBurst = 16) @trusted
    {
        if (!started || ops.rxOneFn is null)
            return 0;

        size_t received = 0;
        while (received < maxBurst && !rxRing.full())
        {
            UkNetbuf* pkt = null;
            int rc = ops.rxOneFn(ops.devHandle, 0, &pkt);
            if (rc < 0 || pkt is null)
                break;

            if ((rc & UK_NETDEV_STATUS_SUCCESS) == 0)
            {
                if (ops.freeNetbufFn !is null)
                    ops.freeNetbufFn(ops.devHandle, pkt);
                break;
            }

            if (pkt.data !is null && pkt.len > 0 && pkt.len <= MAX_PACKET_LEN)
            {
                const(ubyte)[] view = (cast(const(ubyte)*) pkt.data)[0 .. pkt.len];
                ulong ts = clock.monotonicNs();
                rxRing.push(view, ts, 0);
                received++;
            }

            if (ops.freeNetbufFn !is null)
                ops.freeNetbufFn(ops.devHandle, pkt);

            if ((rc & UK_NETDEV_STATUS_MORE) == 0)
                break;
        }
        return received;
    }

    /// Pops one received packet into dst. Returns false if none available.
    bool recvPacket(ubyte[] dst, out size_t outLen, out ulong tsNs)
    {
        return rxRing.popCopy(dst, outLen, tsNs);
    }

    /// Stages an outgoing packet slice into the TX ring.
    bool stageTx(const(ubyte)[] pkt)
    {
        if (!started || pkt.length == 0 || pkt.length > MAX_PACKET_LEN)
            return false;
        return txRing.push(pkt, clock.monotonicNs(), devInfo.nbEncapTx);
    }

    /// Flushes up to maxBurst staged TX packets to the driver.
    size_t flushTx(size_t maxBurst = 16) @trusted
    {
        if (!started || ops.txOneFn is null || ops.allocNetbufFn is null)
            return 0;

        size_t sent = 0;
        while (sent < maxBurst && !txRing.empty())
        {
            size_t slotIdx;
            if (!txRing.acquireRead(slotIdx))
                break;

            const pktSlice = txRing.constSlotAt(slotIdx).constSlice();
            UkNetbuf* nb = ops.allocNetbufFn(ops.devHandle, pktSlice.length, devInfo.nbEncapTx);
            if (nb is null)
                break;

            if (nb.data !is null && pktSlice.length > 0)
            {
                ubyte* dst = cast(ubyte*) nb.data;
                dst[0 .. pktSlice.length] = pktSlice[];
                nb.len = pktSlice.length;
            }

            int rc = ops.txOneFn(ops.devHandle, 0, nb);
            if (rc < 0 || (rc & UK_NETDEV_STATUS_SUCCESS) == 0)
            {
                if (ops.freeNetbufFn !is null)
                    ops.freeNetbufFn(ops.devHandle, nb);
                break;
            }

            txRing.releaseRead();
            sent++;
        }
        return sent;
    }
}

unittest
{
    import core.stdc.stdlib : malloc, free;

    struct MockLoopbackDev
    {
        UkHwAddr mac;
        ushort mtu = 1500;
        bool configured;
        bool started;
        PacketRing!8 wire;
    }

    static int mockInfoGet(void* dev, UkNetdevInfo* info) @system @nogc nothrow
    {
        info.maxRxQueues = 1;
        info.maxTxQueues = 1;
        info.maxMtu = 1500;
        info.nbEncapTx = 0;
        info.nbEncapRx = 0;
        return 0;
    }

    static int mockConfigure(void* dev, const(UkNetdevConf)* conf) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        if (conf.nbRxQueues != 1 || conf.nbTxQueues != 1)
            return NetdevStatus.errInvalid;
        m.configured = true;
        return 0;
    }

    static int mockRxqConf(void* dev, ushort qid, ushort nbDesc, UkNetdevRxqConf* conf) @system @nogc nothrow
    {
        return qid == 0 ? 0 : NetdevStatus.errInvalid;
    }

    static int mockTxqConf(void* dev, ushort qid, ushort nbDesc, UkNetdevTxqConf* conf) @system @nogc nothrow
    {
        return qid == 0 ? 0 : NetdevStatus.errInvalid;
    }

    static int mockStart(void* dev) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        m.started = true;
        return 0;
    }

    static int mockStop(void* dev) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        m.started = false;
        return 0;
    }

    static const(UkHwAddr)* mockHwaddrGet(void* dev) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        return &m.mac;
    }

    static ushort mockMtuGet(void* dev) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        return m.mtu;
    }

    static UkNetbuf* mockAllocNetbuf(void* dev, size_t len, ushort headroom) @system @nogc nothrow
    {
        auto nb = cast(UkNetbuf*) malloc(UkNetbuf.sizeof);
        if (nb is null)
            return null;
        size_t total = len + headroom;
        void* raw = malloc(total);
        if (raw is null)
        {
            free(nb);
            return null;
        }
        nb.buf = raw;
        nb.buflen = total;
        nb.data = (cast(ubyte*) raw) + headroom;
        nb.len = len;
        nb.flags = 0;
        return nb;
    }

    static void mockFreeNetbuf(void* dev, UkNetbuf* pkt) @system @nogc nothrow
    {
        if (pkt !is null)
        {
            if (pkt.buf !is null)
                free(pkt.buf);
            free(pkt);
        }
    }

    static int mockTxOne(void* dev, ushort qid, UkNetbuf* pkt) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        if (!m.started || pkt is null || pkt.data is null)
            return NetdevStatus.errInvalid;
        const(ubyte)[] view = (cast(const(ubyte)*) pkt.data)[0 .. pkt.len];
        if (!m.wire.push(view, 0, 0))
            return NetdevStatus.errAgain;
        mockFreeNetbuf(dev, pkt);
        return UK_NETDEV_STATUS_SUCCESS;
    }

    static int mockRxOne(void* dev, ushort qid, UkNetbuf** pkt) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        if (!m.started || m.wire.empty())
            return 0;
        size_t idx;
        if (!m.wire.acquireRead(idx))
            return 0;
        const view = m.wire.constSlotAt(idx).constSlice();
        UkNetbuf* nb = mockAllocNetbuf(dev, view.length, 0);
        if (nb is null)
            return NetdevStatus.errNomem;
        (cast(ubyte*) nb.data)[0 .. view.length] = view[];
        m.wire.releaseRead();
        *pkt = nb;
        return m.wire.empty() ? UK_NETDEV_STATUS_SUCCESS : (UK_NETDEV_STATUS_SUCCESS | UK_NETDEV_STATUS_MORE);
    }

    MockLoopbackDev mockDev;
    mockDev.mac.addrBytes = [0x02, 0x00, 0x00, 0x11, 0x22, 0x33];

    UkNetdevOps ops;
    () @trusted { ops.devHandle = &mockDev; }();
    ops.infoGetFn = &mockInfoGet;
    ops.configureFn = &mockConfigure;
    ops.rxqConfigureFn = &mockRxqConf;
    ops.txqConfigureFn = &mockTxqConf;
    ops.startFn = &mockStart;
    ops.stopFn = &mockStop;
    ops.hwaddrGetFn = &mockHwaddrGet;
    ops.mtuGetFn = &mockMtuGet;
    ops.rxOneFn = &mockRxOne;
    ops.txOneFn = &mockTxOne;
    ops.allocNetbufFn = &mockAllocNetbuf;
    ops.freeNetbufFn = &mockFreeNetbuf;

    auto shim = NetdevShim.create(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert(!shim.isStarted());
    assert(shim.init());
    assert(shim.macAddress() == [0x02, 0x00, 0x00, 0x11, 0x22, 0x33]);
    assert(shim.mtu() == 1500);

    // Staging before start must fail.
    static immutable ubyte[14] frame = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x02, 0x00, 0x00, 0x11, 0x22, 0x33,
        0x08, 0x06
    ];
    assert(!shim.stageTx(frame[]));

    assert(shim.start());
    assert(shim.isStarted());
    assert(shim.stageTx(frame[]));
    assert(shim.txPending() == 1);

    assert(shim.flushTx(16) == 1);
    assert(shim.txPending() == 0);

    assert(shim.pollRx(16) == 1);
    assert(shim.rxPending() == 1);

    ubyte[64] rxBuf;
    size_t rxLen;
    ulong rxTs;
    assert(shim.recvPacket(rxBuf[], rxLen, rxTs));
    assert(rxLen == 14);
    assert(rxTs > 0);
    assert(rxBuf[0 .. 14] == frame[]);
    assert(shim.rxPending() == 0);

    shim.stop();
    assert(!shim.isStarted());
}
