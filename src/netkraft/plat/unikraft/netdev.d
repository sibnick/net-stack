/// Unikraft uknetdev driver shims and ring-buffered packet I/O.
module netkraft.plat.unikraft.netdev;

import netkraft.net.classify : ClassifyVerdict, PolicyState, SYN_COOKIE_FRAME_LEN,
    buildStatelessQuicRetryFrame, buildStatelessSynCookieFrame, classifyPacket;
import netkraft.net.wire.checksum : tcpChecksum, tcpv6Checksum, udpChecksum, udpv6Checksum;
import netkraft.net.wire.headers : ETH_HLEN, IPV4_HLEN_MIN, IPPROTO_TCP,
    IPPROTO_UDP, TCP_HLEN_MIN, UDP_HLEN;
import netkraft.plat.unikraft.alloc : UkAllocator, UkAllocOps;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.ring : DEFAULT_RING_CAPACITY, MAX_PACKET_LEN,
    NUM_RX_TIERS, PacketRing, RxTier, TieredRxRings;

@safe @nogc nothrow:

// Yield hooks for the bounded spin in NetdevQueueT's TX gate.
// [Ticket d9e9369b56]
version (Unikraft)
    extern (C) void netkraft_uk_sched_yield(); // netdev_abi.c: uk_sched_yield wrapper
else
    extern (C) int sched_yield();

/// Status codes matching Unikraft uk_netdev return conventions.
enum NetdevStatus : int
{
    ok = 0,
    more = 1,
    errIo = -5,
    errAgain = -11,
    errNomem = -12,
    errBusy = -16,
    errInvalid = -22,
}

/// Status flags from uk_netdev_rx_one and uk_netdev_tx_one.
enum uint UK_NETDEV_STATUS_SUCCESS = 1 << 0;
enum uint UK_NETDEV_STATUS_MORE = 1 << 1;
enum uint UK_NETDEV_STATUS_UNDERRUN = 1 << 2;

/// Device feature bit mirroring Unikraft uk_netdev_info.features: the
/// device completes partial transport checksums on submit.
enum uint UK_NETDEV_F_PARTIAL_CSUM = 1 << 2;

/// Device feature bit mirroring Unikraft uk_netdev_info.features: the
/// device splits one large TCP frame at the reported segment size.
/// [Ticket 81e97e63fb]
enum uint UK_NETDEV_F_TSO4 = 1 << 3;

/// Buffer flag bits mirroring Unikraft uk_netbuf.flags. DATA_VALID
/// marks a hardware-validated RX frame; PARTIAL_CSUM marks a TX frame
/// whose transport checksum field carries a seed for the device to
/// complete; GSO_TCPV4 marks a TX frame the device may split into
/// gso_size segments, copying header_len header bytes into each.
/// [Ticket f68a61f8b4, 81e97e63fb]
enum ubyte UK_NETBUF_F_DATA_VALID = 1 << 0;
enum ubyte UK_NETBUF_F_PARTIAL_CSUM = 1 << 1;
enum ubyte UK_NETBUF_F_GSO_TCPV4 = 1 << 2;

/// True for the transient RX drain ends: -EAGAIN (the queue is not
/// ready) and the UNDERRUN bit (the driver could not refill its
/// receive buffers). Like an empty ring they stop the drain and
/// carry no fault. [Ticket 57287a2053]
private bool rxStatusTransient(int rc) pure nothrow
{
    return rc == cast(int) NetdevStatus.errAgain || (rc >= 0 && (rc & UK_NETDEV_STATUS_UNDERRUN) != 0);
}

version (Unikraft) extern (C) @nogc nothrow void _uk_printk(int flags,
        ushort libid, const(char)* srcname, uint srcline, const(char)* fmt, ...);

/// Prints one diagnostic line for the hard RX status that latched
/// ioError. Callers invoke it only on the latch transition, so a
/// queue that already latched stays silent. Writes via uk_printk so
/// the line reaches the serial console even when the application
/// redirects stderr. The host harness has no ukprint, so it keeps
/// the plain printf line. [Ticket 78729e6f79]
private void logRxIoError(int rc) @trusted @nogc nothrow
{
    version (Unikraft)
        _uk_printk(3, 0, "netkraft", 0, "netkraft netdev: RX hard status rc=%d\n", rc);
    else
    {
        import core.stdc.stdio : printf;

        printf("netkraft netdev: RX hard status rc=%d\n", rc);
    }
}

/// Prints one diagnostic line for the first TX gate invariant trip:
/// an occupied TX slot with no buffer behind it. Reported once per
/// handle. Same serial-console rule as logRxIoError. [Ticket
/// d9e9369b56]
private void logTxNullTrip(ushort qid) @trusted @nogc nothrow
{
    version (Unikraft)
        _uk_printk(3, 0, "netkraft", 0,
                "netkraft netdev: TX gate invariant trip on qid %d, slot empty\n", qid);
    else
    {
        import core.stdc.stdio : printf;

        printf("netkraft netdev: TX gate invariant trip on qid %d, slot empty\n", qid);
    }
}

/// Completes a driver-marked partial transport checksum in software.
/// A virtio device that negotiated GUEST_CSUM hands RX frames over
/// with the PARTIAL_CSUM netbuf flag while the transport checksum
/// field still holds only the seed: the device did not compute the
/// final checksum, and the stack software verify silently drops such
/// a frame. The shim owns the buffer until it frees it, so it
/// finishes the checksum here: zero the field, recompute the full
/// IPv4 transport checksum over the segment, and store it. The frame
/// then carries DATA_VALID, so every RX consumer sees a validated
/// frame. Frames the shim cannot complete - non-IPv4, fragmented,
/// unknown protocol, or truncated - only lose the partial mark and
/// stay on the software verify. [Ticket 57287a2053]
private void completeRxPartialCsum(void* data, ushort len, ref ubyte flags) @trusted
{
    if ((flags & UK_NETBUF_F_PARTIAL_CSUM) == 0)
        return;
    flags = cast(ubyte)(flags & ~UK_NETBUF_F_PARTIAL_CSUM);
    if (data is null || len < ETH_HLEN + UDP_HLEN)
        return;
    ubyte[] frame = (cast(ubyte*) data)[0 .. len];
    ushort ethType = cast(ushort)((cast(ushort) frame[12] << 8) | frame[13]);
    size_t l3Off = ETH_HLEN;
    // Unwrap a single 802.1Q VLAN tag if present.
    if (ethType == 0x8100)
    {
        if (len < ETH_HLEN + 4 + UDP_HLEN)
            return;
        ethType = cast(ushort)((cast(ushort) frame[16] << 8) | frame[17]);
        l3Off = ETH_HLEN + 4;
    }
    if (ethType == 0x0800)
    {
        if (len < l3Off + IPV4_HLEN_MIN + UDP_HLEN || (frame[l3Off] >> 4) != 4)
            return;
        immutable size_t ihlBytes = cast(size_t)(frame[l3Off] & 0x0F) * 4;
        if (ihlBytes < IPV4_HLEN_MIN || l3Off + ihlBytes + UDP_HLEN > len)
            return;
        immutable ushort totalLen = cast(ushort)((cast(ushort) frame[l3Off + 2] << 8) | frame[l3Off + 3]);
        if (totalLen < ihlBytes || l3Off + totalLen > len)
            return;
        // IPv4 flags ride in the top three bits of byte 6: bit 0x20 is MF,
        // the rest plus byte 7 carry the fragment offset.
        if ((frame[l3Off + 6] & 0x20) != 0 || (frame[l3Off + 6] & 0x1F) != 0
                || frame[l3Off + 7] != 0)
            return;
        immutable size_t l4 = l3Off + ihlBytes;
        immutable size_t l4End = l3Off + totalLen;
        immutable ubyte proto = frame[l3Off + 9];
        ubyte[4] srcIp;
        srcIp[] = frame[l3Off + 12 .. l3Off + 16];
        ubyte[4] dstIp;
        dstIp[] = frame[l3Off + 16 .. l3Off + 20];
        if (proto == IPPROTO_TCP)
        {
            if (l4End < l4 + TCP_HLEN_MIN)
                return;
            frame[l4 + 16 .. l4 + 18] = 0;
            immutable ushort csum = tcpChecksum(srcIp, dstIp, frame[l4 .. l4End]);
            frame[l4 + 16] = cast(ubyte)(csum >> 8);
            frame[l4 + 17] = cast(ubyte) csum;
            flags |= UK_NETBUF_F_DATA_VALID;
            return;
        }
        if (proto == IPPROTO_UDP)
        {
            if (l4End < l4 + UDP_HLEN)
                return;
            frame[l4 + 6 .. l4 + 8] = 0;
            immutable ushort csum = udpChecksum(srcIp, dstIp, frame[l4 .. l4End]);
            frame[l4 + 6] = cast(ubyte)(csum >> 8);
            frame[l4 + 7] = cast(ubyte) csum;
            flags |= UK_NETBUF_F_DATA_VALID;
        }
        return;
    }
    if (ethType == 0x86DD)
    {
        enum size_t IPV6_HLEN = 40;
        if (len < l3Off + IPV6_HLEN + UDP_HLEN || (frame[l3Off] >> 4) != 6)
            return;
        immutable ushort payloadLen = cast(ushort)((cast(ushort) frame[l3Off + 4] << 8) | frame[l3Off + 5]);
        immutable size_t l4 = l3Off + IPV6_HLEN;
        immutable size_t l4End = l4 + payloadLen;
        if (l4End > len)
            return;
        immutable ubyte nextHdr = frame[l3Off + 6];
        ubyte[16] srcIp6;
        srcIp6[] = frame[l3Off + 8 .. l3Off + 24];
        ubyte[16] dstIp6;
        dstIp6[] = frame[l3Off + 24 .. l3Off + 40];
        if (nextHdr == IPPROTO_TCP)
        {
            if (payloadLen < TCP_HLEN_MIN)
                return;
            frame[l4 + 16 .. l4 + 18] = 0;
            immutable ushort csum = tcpv6Checksum(srcIp6, dstIp6, frame[l4 .. l4End]);
            frame[l4 + 16] = cast(ubyte)(csum >> 8);
            frame[l4 + 17] = cast(ubyte) csum;
            flags |= UK_NETBUF_F_DATA_VALID;
            return;
        }
        if (nextHdr == IPPROTO_UDP)
        {
            if (payloadLen < UDP_HLEN)
                return;
            frame[l4 + 6 .. l4 + 8] = 0;
            immutable ushort csum = udpv6Checksum(srcIp6, dstIp6, frame[l4 .. l4End]);
            frame[l4 + 6] = cast(ubyte)(csum >> 8);
            frame[l4 + 7] = cast(ubyte) csum;
            flags |= UK_NETBUF_F_DATA_VALID;
        }
    }
}

/// Offload description for one staged TX frame. partialCsum keeps the
/// checksum-seed mark of ticket f68a61f8b4. gsoTcp4 with gsoSize above
/// zero asks a TSO4-negotiated device to split the frame: the stack
/// builds one full header plus up to GSO_FRAME_MAX payload bytes, the
/// device copies the header into each cut segment and rebuilds the
/// per-segment sequence, lengths, and checksums. The queue handle
/// refuses a GSO mark when the device never advertised TSO4.
/// [Ticket 81e97e63fb]
struct TxOffload
{
    bool partialCsum;
    bool gsoTcp4;
    ushort gsoSize;
}

/// Largest GSO frame the stack stages: one Ethernet plus IPv4 plus a
/// 24-byte TCP header, plus two full 1460-byte segments and the 4-byte
/// MSS option slack. Kept under the 4096-byte pooled netbuf object so
/// one buffer always holds one frame. [Ticket 81e97e63fb]
enum size_t GSO_FRAME_MAX = 14 + 20 + 24 + 2 * 1460;

/// Opaque pointer to a Unikraft network buffer.
struct UkNetbuf;

/// Logical Ethernet address copied from the Unikraft header type.
struct UkHwAddr
{
    ubyte[6] addrBytes;
}

/// Device capability values copied from the Unikraft header type.
struct UkNetdevInfo
{
    ushort maxRxQueues;
    ushort maxTxQueues;
    ushort maxMtu;
    ushort nbEncapTx;
    ushort nbEncapRx;
    ushort ioAlign;
    uint features;
}

/// Device settings passed through the header-backed adapter.
struct UkNetdevConf
{
    ushort nbRxQueues;
    ushort nbTxQueues;
    ubyte lro;
}

/// One frame pulled by a batch RX pop. Layout matches netkraft_rx_slot.
/// [Ticket 8544104a75]
struct UkRxSlot
{
    UkNetbuf* pkt;
    void* data;
    ushort len;
    ubyte flags;
}

/// Stop status of a batch RX pop. Layout matches netkraft_rx_end.
/// [Ticket 8544104a75]
struct UkRxEnd
{
    UkNetbuf* pkt; /// buffer to free, or null
    int rc; /// raw status of the stopping call
    int bad; /// 1 when the loop stopped on a failed pop
    int underrun; /// 1 when a delivered frame carried the underrun bit
}

/// Function pointer table for the safe driver boundary.
struct UkNetdevOps
{
@system @nogc nothrow:
    void* devHandle;
    int function(void* dev, UkNetdevInfo* info) infoGetFn;
    int function(void* dev, const(UkNetdevConf)* conf) configureFn;
    int function(void* dev, ushort qid, ushort nbDesc, void* allocator) rxqConfigureFn;
    int function(void* dev, ushort qid, ushort nbDesc, void* allocator) txqConfigureFn;
    int function(void* dev) startFn;
    int function(void* dev) stopFn;
    int function(void* dev, UkHwAddr* address) hwaddrGetFn;
    ushort function(void* dev) mtuGetFn;
    int function(void* dev, ushort qid, UkNetbuf** pkt) rxOneFn;
    int function(void* dev, ushort qid, UkNetbuf* pkt) txOneFn;
    /// Rings the device TX doorbell once: delivers every frame an
    /// accepted txOneFn call enqueued but did not notify. The pinned
    /// core exports it only when the deferred-kick patch is applied
    /// (samples/go-httpbin/patches/core-virtio-deferred-kick.patch,
    /// ticket 9708d7c1cd); without the patch the wrapper answers
    /// -ENOSYS on first use and the shim keeps per-frame notifies.
    int function(void* dev) txKickFn;
    /// Batch RX pop: one call delivers up to max frame slots and the
    /// stop status. cap is the real capacity of the slot array behind
    /// slots; the shim stops at the smaller bound. Null on mock ops;
    /// poll paths then use rxOneFn. [Ticket 8544104a75, f20b7138d2]
    int function(void* dev, ushort qid, UkRxSlot* slots, int max, int cap, UkRxEnd* end) rxBurstFn;
    UkNetbuf* function(void* dev, void* allocator, size_t len, ushort headroom, ushort alignment) allocNetbufFn;
    void* function(UkNetbuf* pkt) netbufDataFn;
    ushort function(UkNetbuf* pkt) netbufLengthFn;
    void function(UkNetbuf* pkt, ushort len) netbufSetLengthFn;
    ubyte function(UkNetbuf* pkt) netbufFlagsFn;
    void function(UkNetbuf* pkt, ushort csumStart, ushort csumOffset) netbufSetPartialCsumFn;
    /// Marks a netbuf as a GSO TCP/IPv4 frame: sets the GSO flag plus
    /// the header span to copy per segment and the segment payload
    /// size. [Ticket 81e97e63fb]
    void function(UkNetbuf* pkt, ushort headerLen, ushort gsoSize) netbufSetGsoFn;
    void function(void* dev, UkNetbuf* pkt) freeNetbufFn;
}

version (Unikraft)
{
    private extern (C) @nogc nothrow
    {
        void* netkraft_uk_netdev_get(uint id);
        int netkraft_uk_netdev_probe(void* dev);
        void netkraft_uk_netdev_info_get(void* dev, ushort* maxRxQueues, ushort* maxTxQueues, ushort* maxMtu,
                ushort* nbEncapTx, ushort* nbEncapRx, ushort* ioAlign, uint* features);
        int netkraft_uk_netdev_configure(void* dev, ushort rxQueues, ushort txQueues, ubyte lro);
        int netkraft_uk_netdev_rxq_configure(void* dev, ushort qid, ushort nbDesc, void* allocator);
        int netkraft_uk_netdev_txq_configure(void* dev, ushort qid, ushort nbDesc, void* allocator);
        int netkraft_uk_netdev_start(void* dev);
        int netkraft_uk_netdev_hwaddr_get(void* dev, ubyte* address);
        ushort netkraft_uk_netdev_mtu_get(void* dev);
        int netkraft_uk_netdev_rx_one(void* dev, ushort qid, void** pkt);
        int netkraft_uk_netdev_tx_one(void* dev, ushort qid, void* pkt);
        int netkraft_uk_netdev_tx_kick(void* dev);
        int netkraft_uk_netdev_rx_burst(void* dev, ushort qid,
                UkRxSlot* slots, int max, int cap, UkRxEnd* end);
        void* netkraft_uk_netbuf_alloc(void* allocator, size_t len,
                ushort headroom, ushort alignment);
        void* netkraft_uk_netbuf_data(void* pkt);
        ushort netkraft_uk_netbuf_len(void* pkt);
        void netkraft_uk_netbuf_set_len(void* pkt, ushort len);
        ubyte netkraft_uk_netbuf_flags(void* pkt);
        void netkraft_uk_netbuf_set_partial_csum(void* pkt, ushort csumStart, ushort csumOffset);
        void netkraft_uk_netbuf_set_gso(void* pkt, ushort headerLen, ushort gsoSize);
        void netkraft_uk_netbuf_free(void* pkt);
    }

    private int ukInfoGet(void* dev, UkNetdevInfo* info) @system @nogc nothrow
    {
        netkraft_uk_netdev_info_get(dev, &info.maxRxQueues, &info.maxTxQueues,
                &info.maxMtu, &info.nbEncapTx, &info.nbEncapRx, &info.ioAlign, &info.features);
        return 0;
    }

    private int ukConfigure(void* dev, const(UkNetdevConf)* conf) @system @nogc nothrow
    {
        return netkraft_uk_netdev_configure(dev, conf.nbRxQueues, conf.nbTxQueues, conf.lro);
    }

    private int ukRxqConfigure(void* dev, ushort qid, ushort nbDesc, void* allocator) @system @nogc nothrow
    {
        return netkraft_uk_netdev_rxq_configure(dev, qid, nbDesc, allocator);
    }

    private int ukTxqConfigure(void* dev, ushort qid, ushort nbDesc, void* allocator) @system @nogc nothrow
    {
        return netkraft_uk_netdev_txq_configure(dev, qid, nbDesc, allocator);
    }

    private int ukStart(void* dev) @system @nogc nothrow
    {
        return netkraft_uk_netdev_start(dev);
    }

    private int ukHwaddrGet(void* dev, UkHwAddr* address) @system @nogc nothrow
    {
        return netkraft_uk_netdev_hwaddr_get(dev, address.addrBytes.ptr);
    }

    private ushort ukMtuGet(void* dev) @system @nogc nothrow
    {
        return netkraft_uk_netdev_mtu_get(dev);
    }

    private int ukRxOne(void* dev, ushort qid, UkNetbuf** pkt) @system @nogc nothrow
    {
        void* rawPkt;
        int rc = netkraft_uk_netdev_rx_one(dev, qid, &rawPkt);
        *pkt = cast(UkNetbuf*) rawPkt;
        return rc;
    }

    private int ukTxOne(void* dev, ushort qid, UkNetbuf* pkt) @system @nogc nothrow
    {
        return netkraft_uk_netdev_tx_one(dev, qid, cast(void*) pkt);
    }

    private int ukTxKick(void* dev) @system @nogc nothrow
    {
        return netkraft_uk_netdev_tx_kick(dev);
    }

    private int ukRxBurst(void* dev, ushort qid, UkRxSlot* slots, int max, int cap, UkRxEnd* end) @system @nogc nothrow
    {
        return netkraft_uk_netdev_rx_burst(dev, qid, slots, max, cap, end);
    }

    private UkNetbuf* ukAllocNetbuf(void* dev, void* allocator, size_t len,
            ushort headroom, ushort alignment) @system @nogc nothrow
    {
        return cast(UkNetbuf*) netkraft_uk_netbuf_alloc(allocator, len, headroom, alignment);
    }

    private void ukFreeNetbuf(void* dev, UkNetbuf* pkt) @system @nogc nothrow
    {
        if (pkt !is null)
            netkraft_uk_netbuf_free(cast(void*) pkt);
    }

    private ubyte ukNetbufFlags(UkNetbuf* pkt) @system @nogc nothrow
    {
        return netkraft_uk_netbuf_flags(cast(void*) pkt);
    }

    private void ukNetbufSetPartialCsum(UkNetbuf* pkt, ushort csumStart, ushort csumOffset) @system @nogc nothrow
    {
        netkraft_uk_netbuf_set_partial_csum(cast(void*) pkt, csumStart, csumOffset);
    }

    private void ukNetbufSetGso(UkNetbuf* pkt, ushort headerLen, ushort gsoSize) @system @nogc nothrow
    {
        netkraft_uk_netbuf_set_gso(cast(void*) pkt, headerLen, gsoSize);
    }

    /// Binds a Unikraft uk_netdev device by index.
    bool bindUnikraftNetdev(uint devId, out UkNetdevOps ops) @trusted
    {
        void* raw = netkraft_uk_netdev_get(devId);
        if (raw is null || netkraft_uk_netdev_probe(raw) < 0)
            return false;
        ops.devHandle = raw;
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
        ops.txKickFn = &ukTxKick;
        ops.rxBurstFn = &ukRxBurst;
        ops.allocNetbufFn = &ukAllocNetbuf;
        ops.netbufDataFn = &ukNetbufData;
        ops.netbufLengthFn = &ukNetbufLength;
        ops.netbufSetLengthFn = &ukSetNetbufLength;
        ops.netbufFlagsFn = &ukNetbufFlags;
        ops.netbufSetPartialCsumFn = &ukNetbufSetPartialCsum;
        ops.netbufSetGsoFn = &ukNetbufSetGso;
        ops.freeNetbufFn = &ukFreeNetbuf;
        return true;
    }

    private void* ukNetbufData(UkNetbuf* pkt) @system @nogc nothrow
    {
        return netkraft_uk_netbuf_data(cast(void*) pkt);
    }

    private ushort ukNetbufLength(UkNetbuf* pkt) @system @nogc nothrow
    {
        return netkraft_uk_netbuf_len(cast(void*) pkt);
    }

    private void ukSetNetbufLength(UkNetbuf* pkt, ushort len) @system @nogc nothrow
    {
        netkraft_uk_netbuf_set_len(cast(void*) pkt, len);
    }
}

/// Maximum number of queues that can bind a dedicated per-queue pool.
enum ushort MAX_QUEUE_SLOTS = 16;

/// Default RX burst size drained per poll cycle.
enum size_t DEFAULT_RX_BURST = 32;

/// Default TX batch size flushed per poll cycle.
enum size_t DEFAULT_TX_BURST = DEFAULT_RING_CAPACITY;

/// Default prefix slice length passed to early packet classification.
enum size_t DEFAULT_CLASSIFY_HEAD_BYTES = 128;

/// Default NIC inspection limit per poll cycle when classifier policy is active.
enum size_t DEFAULT_RX_INSPECT_BUDGET = DEFAULT_RX_BURST * 4;

/// Maximum packet length allowed on txImmediate control fast path.
enum size_t TX_IMMEDIATE_MAX_BYTES = 96;

/// Maps non-drop classifier verdicts to tiered RX queues.
RxTier tierForVerdict(ClassifyVerdict verdict) pure @safe @nogc nothrow
{
    final switch (verdict)
    {
    case ClassifyVerdict.control:
        return RxTier.control;
    case ClassifyVerdict.high:
        return RxTier.high;
    case ClassifyVerdict.drop:
    case ClassifyVerdict.normal:
        return RxTier.normal;
    case ClassifyVerdict.low:
        return RxTier.low;
    }
}

/// Classifier and ring counters tracked by NetdevShim.
struct NetdevClassifierStats
{
    ulong rxInspected;
    ulong rxClassifiedDrop;
    ulong rxRingCopies;
    ulong[NUM_RX_TIERS] rxAdmittedByTier;
    ulong[NUM_RX_TIERS] rxDroppedRingFull;
    ulong txImmediateSent;
    ulong txImmediateFailed;
    ulong synCookieTxImmediate;
    ulong quicRetryTxImmediate;
}

/// The process's primary TX shim. The posix ABI opens one TX batch
/// window per inline op on this shim, so a send op that emits many
/// frames stages them all and leaves with one flush and one doorbell
/// [Ticket 9708d7c1cd]. setDriver registers the shim it configures;
/// a process with several shims keeps the last one registered.
private __gshared NetdevShim* nkPrimaryShim;

/// Safe driver shim isolating raw pointers and staging packets in ring buffers.
struct NetdevShim
{
@safe @nogc nothrow:
    private UkNetdevOps ops;
    private UkAllocator alloc;
    private PlatformClock clock;
    private TieredRxRings!DEFAULT_RING_CAPACITY rxRings;
    private PacketRing!DEFAULT_RING_CAPACITY txRing;
    private PolicyState* policy;
    private size_t maxInspectPerPoll;
    private NetdevClassifierStats classifierStats;
    private UkNetdevInfo devInfo;
    private ushort rxQueueCount;
    private ushort txQueueCount;
    private ushort rxQueueCursor;
    private ushort txQueueCursor;
    private UkAllocator[MAX_QUEUE_SLOTS] rxPools;
    private UkAllocator[MAX_QUEUE_SLOTS] txPools;
    private bool[MAX_QUEUE_SLOTS] rxPoolBound;
    private bool[MAX_QUEUE_SLOTS] txPoolBound;
    private PolicyState*[MAX_QUEUE_SLOTS] rxPolicies;
    private ubyte[6] cachedMac;
    private ushort cachedMtu = 1500;
    private bool initialized;
    private bool started;
    private bool ioError;
    private bool kickUnsupported; // txKickFn answered an error once
    private int txBatchDepth; // open TX batch windows, ticket 9708d7c1cd
    private bool txDeferFlush; // opt-in cross-syscall TX batching
    private ulong lastRxTsNs;

    /// Creates a shim from driver ops, allocator, and platform clock.
    static NetdevShim create(UkNetdevOps driverOps, UkAllocator allocator, PlatformClock clk) @trusted
    {
        NetdevShim shim;
        shim.ops = driverOps;
        shim.alloc = allocator;
        shim.clock = clk;
        return shim;
    }

    /// Sets driver operations without a temporary ring buffer on the stack.
    /// Clears any per-queue pool bindings; re-bind pools before the next init().
    void setDriver(UkNetdevOps driverOps, UkAllocator allocator, PlatformClock clk) @trusted
    {
        ops = driverOps;
        alloc = allocator;
        clock = clk;
        rxPools = (UkAllocator[MAX_QUEUE_SLOTS]).init;
        txPools = (UkAllocator[MAX_QUEUE_SLOTS]).init;
        rxPoolBound = false;
        txPoolBound = false;
        rxPolicies = (PolicyState*[MAX_QUEUE_SLOTS]).init;
        if (cachedMtu == 0)
            cachedMtu = 1500;
        rxRings.setWeights(TieredRxRings!DEFAULT_RING_CAPACITY.DEFAULT_HIGH_WEIGHT,
                TieredRxRings!DEFAULT_RING_CAPACITY.DEFAULT_NORMAL_WEIGHT);
        nkPrimaryShim = &this;
    }

    /// Binds a dedicated allocator pool to RX queue qid for the next init().
    /// The pool supplies every RX refill buffer on that queue. Unbound queues
    /// fall back to the shim allocator. Call before init(); one pool per
    /// queue-pair core keeps allocation lock-free (ukallocpool ownership).
    bool bindRxQueuePool(ushort qid, UkAllocator pool) @trusted
    {
        if (initialized || qid >= MAX_QUEUE_SLOTS)
            return false;
        rxPools[qid] = pool;
        rxPoolBound[qid] = true;
        return true;
    }

    /// Binds a dedicated allocator pool to TX queue qid for the next init().
    /// The pool also supplies frames staged for transmission while that queue
    /// leads the round-robin; frames land on another queue return to the
    /// owning pool through the pool's cross-CPU free path. Call before init().
    bool bindTxQueuePool(ushort qid, UkAllocator pool) @trusted
    {
        if (initialized || qid >= MAX_QUEUE_SLOTS)
            return false;
        txPools[qid] = pool;
        txPoolBound[qid] = true;
        return true;
    }

    /// Configures device queues and caches MAC address and MTU.
    bool init(ushort rxDesc = 64, ushort txDesc = 64, ushort rxQueues = 1, ushort txQueues = 1) @trusted
    {
        if (ops.devHandle is null || ops.configureFn is null)
            return false;

        if (ops.infoGetFn !is null)
        {
            if (ops.infoGetFn(ops.devHandle, &devInfo) < 0)
                return false;
        }
        if (devInfo.maxRxQueues == 0)
            devInfo.maxRxQueues = 1;
        if (devInfo.maxTxQueues == 0)
            devInfo.maxTxQueues = 1;
        if (rxQueues == 0 || txQueues == 0 || rxQueues > devInfo.maxRxQueues
                || txQueues > devInfo.maxTxQueues || rxQueues > MAX_QUEUE_SLOTS
                || txQueues > MAX_QUEUE_SLOTS)
            return false;

        UkNetdevConf conf;
        conf.nbRxQueues = rxQueues;
        conf.nbTxQueues = txQueues;
        conf.lro = 0;
        if (ops.configureFn(ops.devHandle, &conf) < 0)
            return false;

        if (ops.rxqConfigureFn !is null)
        {
            for (ushort qid; qid < rxQueues; qid++)
                if (ops.rxqConfigureFn(ops.devHandle, qid, rxDesc,
                        rxPoolBound[qid] ? rxPools[qid].rawHandle() : alloc.rawHandle()) < 0)
                    return false;
        }

        if (ops.txqConfigureFn !is null)
        {
            for (ushort qid; qid < txQueues; qid++)
                if (ops.txqConfigureFn(ops.devHandle, qid, txDesc,
                        txPoolBound[qid] ? txPools[qid].rawHandle() : alloc.rawHandle()) < 0)
                    return false;
        }
        rxQueueCount = rxQueues;
        txQueueCount = txQueues;
        rxQueueCursor = 0;
        txQueueCursor = 0;

        if (ops.hwaddrGetFn !is null)
        {
            UkHwAddr hw;
            if (ops.hwaddrGetFn(ops.devHandle, &hw) > 0)
            {
                foreach (i; 0 .. cachedMac.length)
                    cachedMac[i] = hw.addrBytes[i];
            }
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
        lastRxTsNs = 0;
        rxRings.reset();
        rxRings.setWeights(rxRings.DEFAULT_HIGH_WEIGHT,
                rxRings.DEFAULT_NORMAL_WEIGHT);
        txRing.reset();
    }

    /// Attaches or detaches the shared early-drop PolicyState.
    void attachPolicy(PolicyState* p) @trusted
    {
        policy = p;
    }

    /// Returns the attached PolicyState pointer, or null when inactive.
    const(PolicyState)* activePolicy() const
    {
        return policy;
    }

    /// Sets the RX inspection budget per poll cycle (0 restores default).
    void setInspectBudget(size_t budget)
    {
        maxInspectPerPoll = budget;
    }

    /// Returns classifier and ring accounting counters.
    ref const(NetdevClassifierStats) stats() const return
    {
        return classifierStats;
    }

    /// Resets classifier and ring accounting counters.
    void resetStats()
    {
        classifierStats = NetdevClassifierStats.init;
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

    /// Returns true when the bound device completes partial transport
    /// checksums on submit. init() caches the advertised features, so
    /// this answers from the one-time bring-up negotiation. Enable the
    /// stack seed path only when this reports true; without the bit the
    /// software checksum path stays active. [Ticket f68a61f8b4]
    bool supportsChecksumOffload() const
    {
        return (devInfo.features & UK_NETDEV_F_PARTIAL_CSUM) != 0;
    }

    /// Returns true when the bound device splits one large TCP frame
    /// at the reported segment size (TSO4). init() caches the
    /// advertised features, so this answers from the one-time
    /// bring-up negotiation. The stack emits GSO frames only when
    /// this reports true. [Ticket 81e97e63fb]
    bool supportsSegmentOffload() const
    {
        return (devInfo.features & UK_NETDEV_F_TSO4) != 0;
    }

    /// Returns true after a hard RX driver status latched the sticky
    /// error flag. Transient drain ends - an empty ring, -EAGAIN, and
    /// the UNDERRUN bit - never set it. [Ticket 57287a2053]
    bool hasIoError() const
    {
        return ioError;
    }

    /// Latches the sticky RX ioError on a hard driver status and
    /// prints the status once per latch. Transient drain ends never
    /// reach here. [Ticket 57287a2053]
    private void latchIoError(int rc) @trusted
    {
        if (!ioError)
            logRxIoError(rc);
        ioError = true;
    }

    /// Returns the configured RX queue count.
    ushort rxQueues() const
    {
        return rxQueueCount;
    }

    /// Returns the configured TX queue count.
    ushort txQueues() const
    {
        return txQueueCount;
    }

    /// Binds a private PolicyState to queue qid without aliasing other queues.
    bool bindQueuePolicy(ushort qid, PolicyState* p) @trusted
    {
        if (qid >= MAX_QUEUE_SLOTS)
            return false;
        if (p !is null)
        {
            foreach (other; 0 .. MAX_QUEUE_SLOTS)
            {
                if (other != qid && rxPolicies[other] == p)
                    return false;
            }
        }
        rxPolicies[qid] = p;
        return true;
    }

    /// Binds one queue handle to queueId in place. The handle's TX side
    /// serializes on the internal TX gate [Ticket d9e9369b56]; the RX
    /// poll side expects one driving thread per handle.
    /// Multi-queue shims require a private PolicyState per queue instead of sharing one.
    bool bindQueue(size_t RingCap = DEFAULT_RING_CAPACITY)(ushort queueId,
            ref NetdevQueueT!RingCap outQueue, PolicyState* queuePolicy = null) @trusted
    {
        if (!initialized || queueId >= rxQueueCount || queueId >= txQueueCount)
            return false;
        PolicyState* chosenPolicy = queuePolicy;
        if (chosenPolicy !is null)
        {
            if (!bindQueuePolicy(queueId, chosenPolicy))
                return false;
        }
        else if (rxPolicies[queueId]!is null)
            chosenPolicy = rxPolicies[queueId];
        else if (rxQueueCount == 1)
            chosenPolicy = policy;
        UkAllocator qTxAlloc = txPoolBound[queueId] ? txPools[queueId] : alloc;
        outQueue.bindFromShim(ops, devInfo, qTxAlloc, clock, queueId,
                chosenPolicy, maxInspectPerPoll);
        return true;
    }

    /// Returns the number of received packets waiting across all RX tiers.
    size_t rxPending() const
    {
        return rxRings.totalCount();
    }

    /// Returns the number of received packets waiting in one RX tier.
    size_t rxPendingTier(RxTier tier) const
    {
        return rxRings.count(tier);
    }

    /// Returns the number of outgoing packets waiting in the TX ring.
    size_t txPending() const
    {
        return txRing.count();
    }

    /// Polls packets up to an inspection budget, classifying before copying.
    /// Frees dropped packets with zero ring copy and keeps polling past full low rings.
    size_t pollRx(size_t maxBurst = DEFAULT_RX_BURST, size_t inspectBudget = 0) @trusted
    {
        if (!started || ops.rxOneFn is null || rxQueueCount == 0)
            return 0;

        immutable bool hasPolicy = policy !is null;
        size_t budget = inspectBudget;
        if (budget == 0)
        {
            if (!hasPolicy)
                budget = maxBurst;
            else if (maxInspectPerPoll > 0)
                budget = maxInspectPerPoll;
            else
                budget = maxBurst > DEFAULT_RX_INSPECT_BUDGET ? maxBurst : DEFAULT_RX_INSPECT_BUDGET;
        }
        if (budget == 0)
            return 0;

        size_t received = 0;
        size_t inspected = 0;
        for (size_t qOffset; qOffset < rxQueueCount && inspected < budget; qOffset++)
        {
            if (hasPolicy ? rxRings.allFull() : rxRings.tierFull(RxTier.normal))
                break;

            ushort qid = cast(ushort)((rxQueueCursor + qOffset) % rxQueueCount);
            while (inspected < budget)
            {
                if (hasPolicy ? rxRings.allFull() : rxRings.tierFull(RxTier.normal))
                    break;

                UkNetbuf*[DEFAULT_RX_BURST] burst;
                size_t chunkCap = DEFAULT_RX_BURST;
                immutable size_t rem = budget - inspected;
                if (rem < chunkCap)
                    chunkCap = rem;
                if (!hasPolicy)
                {
                    immutable size_t avail = rxRings.available(RxTier.normal);
                    if (avail < chunkCap)
                        chunkCap = avail;
                }

                size_t burstLen = 0;
                bool hitEnd = false;
                while (burstLen < chunkCap)
                {
                    UkNetbuf* pkt = null;
                    int rc = ops.rxOneFn(ops.devHandle, qid, &pkt);
                    // Ticket 57287a2053: -EAGAIN and the UNDERRUN bit
                    // are transient drain ends, like an empty ring.
                    // They stop the drain and never latch ioError, as
                    // the TX three-way rule of ticket 0ebbf564fa keeps
                    // -EAGAIN retryable. A hard negative status, or a
                    // status that disagrees with the delivered buffer,
                    // stays fatal.
                    immutable bool success = rc >= 0 && (rc & UK_NETDEV_STATUS_SUCCESS) != 0;
                    if (pkt !is null)
                    {
                        if (!success)
                        {
                            latchIoError(rc); // buffer without SUCCESS
                            if (ops.freeNetbufFn !is null)
                                ops.freeNetbufFn(ops.devHandle, pkt);
                            hitEnd = true;
                            break;
                        }
                        burst[burstLen++] = pkt;
                        inspected++;
                        if (rxStatusTransient(rc) || (rc & UK_NETDEV_STATUS_MORE) == 0)
                        {
                            hitEnd = true;
                            break;
                        }
                        continue;
                    }
                    if (success)
                    {
                        latchIoError(rc); // SUCCESS without a buffer
                        hitEnd = true;
                        break;
                    }
                    if (rc != 0 && !rxStatusTransient(rc))
                        latchIoError(rc); // hard error
                    hitEnd = true;
                    break;
                }

                foreach (i; 0 .. burstLen)
                {
                    UkNetbuf* pkt = burst[i];
                    void* data = ops.netbufDataFn is null ? null : ops.netbufDataFn(pkt);
                    ushort len = ops.netbufLengthFn is null ? 0 : ops.netbufLengthFn(pkt);
                    ubyte pktFlags = ops.netbufFlagsFn is null ? 0 : ops.netbufFlagsFn(pkt);
                    if (data !is null && len > 0 && len <= MAX_PACKET_LEN)
                    {
                        // Ticket 57287a2053: finish a driver-marked partial
                        // transport checksum while the shim still owns the
                        // buffer, so the staged copy carries the full
                        // checksum plus the DATA_VALID mark.
                        completeRxPartialCsum(data, len, pktFlags);
                        const(ubyte)[] view = (cast(const(ubyte)*) data)[0 .. len];
                        ulong ts = clock.monotonicNs();
                        if (ts < lastRxTsNs)
                            ts = lastRxTsNs;
                        lastRxTsNs = ts;
                        classifierStats.rxInspected++;

                        RxTier tier = RxTier.normal;
                        bool keep = true;
                        if (hasPolicy)
                        {
                            immutable size_t headLen = len > DEFAULT_CLASSIFY_HEAD_BYTES ? DEFAULT_CLASSIFY_HEAD_BYTES
                                : len;
                            immutable ClassifyVerdict v = classifyPacket(*policy,
                                    view[0 .. headLen], len, ts / 1_000_000UL);
                            if (v == ClassifyVerdict.drop)
                            {
                                keep = false;
                                classifierStats.rxClassifiedDrop++;
                                if (policy.loadLevel >= 2)
                                    emitStatelessDropReply(*policy, view[0 .. headLen], view.length,
                                            ts / 1_000_000UL, classifierStats,
                                            &txImmediateShim, &stageBatchedShim, &this);
                            }
                            else
                                tier = tierForVerdict(v);
                        }

                        if (keep && pushClassifiedRx(rxRings, classifierStats,
                                ioError, hasPolicy, tier, view, ts, pktFlags))
                            received++;
                    }
                    else
                        classifierStats.rxClassifiedDrop++;

                    if (ops.freeNetbufFn !is null)
                        ops.freeNetbufFn(ops.devHandle, pkt);
                }

                if (hitEnd || burstLen == 0)
                    break;
            }
        }
        rxQueueCursor = cast(ushort)((rxQueueCursor + 1) % rxQueueCount);
        return received;
    }

    private static bool txImmediateShim(void* ctx, const(ubyte)[] pkt) @trusted @nogc nothrow
    {
        return (cast(NetdevShim*) ctx).txImmediate(pkt);
    }

    private static bool stageBatchedShim(void* ctx, const(ubyte)[] pkt) @trusted @nogc nothrow
    {
        return (cast(NetdevShim*) ctx).stageTxBatched(pkt);
    }

    /// Pops one received packet into dst using the tier scheduler.
    bool recvPacket(ubyte[] dst, out size_t outLen, out ulong tsNs)
    {
        return rxRings.popCopy(dst, outLen, tsNs);
    }

    /// Pops one received packet into dst and reports its tier.
    bool recvPacketTiered(ubyte[] dst, out size_t outLen, out ulong tsNs, out RxTier outTier)
    {
        return rxRings.popCopy(dst, outLen, tsNs, outTier);
    }

    /// Pops one received packet into dst and reports true when the
    /// device flagged the buffer hardware-validated (DATA_VALID). The
    /// stack skips redundant software checksum verifies on such frames.
    /// [Ticket f68a61f8b4]
    bool recvPacketChecked(ubyte[] dst, out size_t outLen, out ulong tsNs, out bool hwCsumValid)
    {
        ushort flags;
        RxTier ignoredTier;
        if (!rxRings.popCopyChecked(dst, outLen, tsNs, ignoredTier, flags))
            return false;
        hwCsumValid = (flags & UK_NETBUF_F_DATA_VALID) != 0;
        return true;
    }

    /// Allocates and submits one packet directly to the driver TX queue
    /// and reports how the driver answered. See NetdevQueueT.flushTx for
    /// the accepted, retryable, and hard-error rules.
    /// [Ticket 0ebbf564fa]
    private TxSubmit transmitImmediateStatus(const(ubyte)[] pktSlice, const ubyte offloadFlags = 0) @trusted
    {
        if (!started || ops.txOneFn is null || ops.allocNetbufFn is null || txQueueCount == 0)
            return TxSubmit.retryable;

        ushort leadQid = cast(ushort)(txQueueCursor % txQueueCount);
        void* txSrc = txPoolBound[leadQid] ? txPools[leadQid].rawHandle() : alloc.rawHandle();
        UkNetbuf* nb = ops.allocNetbufFn(ops.devHandle, txSrc, pktSlice.length,
                devInfo.nbEncapTx, devInfo.ioAlign);
        if (nb is null)
            return TxSubmit.retryable;

        void* data = ops.netbufDataFn is null ? null : ops.netbufDataFn(nb);
        if (data is null || ops.netbufSetLengthFn is null)
        {
            if (ops.freeNetbufFn !is null)
                ops.freeNetbufFn(ops.devHandle, nb);
            return TxSubmit.retryable;
        }
        ubyte* dst = cast(ubyte*) data;
        // Ticket 8544104a75: one block copy replaces the scalar loop.
        dst[0 .. pktSlice.length] = pktSlice[0 .. pktSlice.length];
        ops.netbufSetLengthFn(nb, cast(ushort) pktSlice.length);

        // Ticket f68a61f8b4: a staged frame marked csumSeed carries a
        // partial transport checksum. Ask the device to complete it by
        // setting the netbuf flag plus the checksum range geometry,
        // parsed from the built headers like the driver classifies it.
        if ((offloadFlags & UK_NETBUF_F_PARTIAL_CSUM) != 0
                && supportsChecksumOffload() && ops.netbufSetPartialCsumFn !is null)
        {
            ushort csumStart;
            ushort csumOffset;
            if (partialCsumGeometry(pktSlice, csumStart, csumOffset))
                ops.netbufSetPartialCsumFn(nb, csumStart, csumOffset);
        }

        bool retryable = false;
        for (size_t qOffset; qOffset < txQueueCount; qOffset++)
        {
            ushort qid = cast(ushort)((txQueueCursor + qOffset) % txQueueCount);
            int rc = ops.txOneFn(ops.devHandle, qid, nb);
            if (rc >= 0 && (rc & UK_NETDEV_STATUS_SUCCESS) != 0)
            {
                txQueueCursor = cast(ushort)((qid + 1) % txQueueCount);
                return TxSubmit.accepted;
            }
            if (isTxRetryable(rc))
                retryable = true;
        }
        if (ops.freeNetbufFn !is null)
            ops.freeNetbufFn(ops.devHandle, nb);
        return retryable ? TxSubmit.retryable : TxSubmit.hardError;
    }

    /// Submits one frame and reports only whether a queue took it.
    private bool transmitImmediateSlice(const(ubyte)[] pktSlice, const ubyte offloadFlags = 0) @trusted
    {
        return transmitImmediateStatus(pktSlice, offloadFlags) == TxSubmit.accepted;
    }

    /// Sends a small (<= 96 byte) control packet directly, bypassing txRing.
    bool txImmediate(const(ubyte)[] pkt) @trusted
    {
        if (!started || pkt.length == 0 || pkt.length > TX_IMMEDIATE_MAX_BYTES)
        {
            classifierStats.txImmediateFailed++;
            return false;
        }
        if (!transmitImmediateSlice(pkt))
        {
            classifierStats.txImmediateFailed++;
            return false;
        }
        // The immediate path submits one frame with no batch behind
        // it: ring the doorbell for it on a deferred-notify driver,
        // or it sits in the virtqueue until the next flush.
        // [Ticket 9708d7c1cd]
        kickTx();
        classifierStats.txImmediateSent++;
        return true;
    }

    /// Stages an outgoing packet slice into the TX ring. csumSeed marks a
    /// frame whose transport checksum field holds a partial seed for the
    /// device to complete on submit. [Ticket f68a61f8b4]
    bool stageTx(const(ubyte)[] pkt, const bool csumSeed = false)
    {
        if (!started || pkt.length == 0 || pkt.length > MAX_PACKET_LEN)
            return false;
        return txRing.push(pkt, clock.monotonicNs(), devInfo.nbEncapTx,
                csumSeed ? cast(ushort) UK_NETBUF_F_PARTIAL_CSUM : cast(ushort) 0);
    }

    /// Stages an outgoing packet slice, flushing a full ring first so
    /// batches larger than txRing capacity never drop frames.
    bool stageTxBatched(const(ubyte)[] pkt, const bool csumSeed = false) @trusted
    {
        if (!started || pkt.length == 0 || pkt.length > MAX_PACKET_LEN)
            return false;
        if (txRing.full())
        {
            if (flushTx(txRing.capacity()) == 0)
                return false;
        }
        return txRing.push(pkt, clock.monotonicNs(), devInfo.nbEncapTx,
                csumSeed ? cast(ushort) UK_NETBUF_F_PARTIAL_CSUM : cast(ushort) 0);
    }

    /// Frame sink for the POSIX bridge (GlueFlush in netkraft.posix.socket).
    /// Stages pkt, then tries one flush so the frame leaves without
    /// waiting for the next pump round. The result reports the staging
    /// step only. A staged frame belongs to the TX ring: a driver ring
    /// that refuses the flush keeps it staged, and a later flushAllTx
    /// sends it. Returns false only when the frame could not be staged.
    ///
    /// Ticket 8d296d1753: the sample sinks returned "staged and flushed".
    /// A full driver ring then made the bridge hold a copy of a frame
    /// that was already staged. The copy went out twice, and while the
    /// hold stayed busy the bridge dropped each newer frame. A dropped
    /// response segment waits for the 1 s minimum RTO.
    bool stageAndKick(const(ubyte)[] pkt, const bool csumSeed = false) @trusted
    {
        if (!stageTxBatched(pkt, csumSeed))
            return false;
        // An open batch window defers the flush: the frame stays in
        // the ring, and endTxBatch sends the batch with one doorbell.
        // [Ticket 9708d7c1cd]
        import core.atomic : MemoryOrder, atomicLoad;

        if (atomicLoad!(MemoryOrder.acq)(*cast(shared int*) &txBatchDepth) == 0)
            flushAllTx(); // a refused batch stays staged for the pump
        return true;
    }

    /// Opens a TX batch window. While any window is open,
    /// stageAndKick stages frames without flushing. The paired
    /// endTxBatch closes the window and sends the batch as one flush.
    /// The caller must be the sole owner of the device for the whole
    /// window: callers hold shard 0's shim lock, the same lock that
    /// serializes every other submit path [Ticket 9708d7c1cd].
    /// Windows nest; the final close sends what the ring holds.
    void beginTxBatch() @trusted
    {
        import core.atomic : atomicOp;

        atomicOp!"+="(*cast(shared int*) &txBatchDepth, 1);
    }

    /// Closes one batch window and sends whatever the staging ring
    /// holds: a close with frames pending flushes them in one batch, so
    /// the window costs one driver flush call and, on a deferred-notify
    /// driver, one doorbell. A close never loses or reorders frames: the
    /// staging ring is FIFO and every frame it hands over was already
    /// accepted by the sink contract. Reports whether it submitted any
    /// frame. [Ticket 9708d7c1cd]
    /// Opt-in cross-syscall TX batching: when true, endTxBatch() leaves
    /// frames staged for the caller's own flush threshold or poll round.
    void setDeferTxFlush(bool defer) @safe @nogc nothrow
    {
        txDeferFlush = defer;
    }

    bool endTxBatch() @trusted
    {
        import core.atomic : MemoryOrder, atomicLoad, cas;

        auto depthPtr = cast(shared int*) &txBatchDepth;
        int cur = atomicLoad!(MemoryOrder.acq)(*depthPtr);
        while (cur > 0)
        {
            if (cas(depthPtr, cur, cur - 1))
            {
                cur -= 1;
                break;
            }
            cur = atomicLoad!(MemoryOrder.acq)(*depthPtr);
        }
        if (cur == 0 && !txDeferFlush && txRing.count() > 0)
            return flushAllTx() > 0;
        return false;
    }

    /// Rings the driver doorbell once, after a batch of accepted
    /// submits. Drivers that notify per submit inside txOneFn leave
    /// txKickFn null (or answer an error once); for those the shim
    /// changes nothing, and this call records that and stops trying.
    /// [Ticket 9708d7c1cd]
    private void kickTx() @trusted
    {
        if (ops.txKickFn is null || kickUnsupported)
            return;
        if (ops.txKickFn(ops.devHandle) != 0)
            kickUnsupported = true;
    }

    /// Flushes every currently staged TX packet to the driver in one batch.
    size_t flushAllTx() @trusted
    {
        immutable size_t pending = txRing.count();
        if (pending == 0)
            return 0;
        return flushTx(pending);
    }

    /// Flushes up to maxBurst staged TX packets to the driver. A frame a
    /// driver ring refuses stays in the ring for a later flush. A frame
    /// every queue rejects with a hard driver error leaves the ring and
    /// sets ioError, so it cannot block the frames behind it forever.
    /// [Ticket 0ebbf564fa]
    size_t flushTx(size_t maxBurst = DEFAULT_TX_BURST) @trusted
    {
        if (!started || ops.txOneFn is null || ops.allocNetbufFn is null)
            return 0;

        size_t sent = 0;
        size_t tried = 0;
        while (tried < maxBurst && !txRing.empty())
        {
            size_t slotIdx;
            if (!txRing.acquireRead(slotIdx))
                break;
            tried++;

            const pktSlice = txRing.constSlotAt(slotIdx).constSlice();
            immutable TxSubmit outcome = transmitImmediateStatus(pktSlice,
                    cast(ubyte) txRing.constSlotAt(slotIdx).flags);
            if (outcome == TxSubmit.accepted)
            {
                txRing.releaseRead();
                sent++;
                continue;
            }
            if (outcome == TxSubmit.retryable)
                break;
            ioError = true;
            txRing.releaseRead();
        }
        // One doorbell per submitted batch: a deferred-notify driver
        // held the ring back to this point. [Ticket 9708d7c1cd]
        if (sent > 0)
            kickTx();
        return sent;
    }
}

/// TX batch window entries for the posix ABI. nk_shard_run brackets
/// each inline op with these, so all frames one op emits share one
/// flush and one doorbell [Ticket 9708d7c1cd]. No-op until a sample
/// registers its device shim through setDriver.
extern (C) void netkraft_netdev_tx_begin() @trusted @nogc nothrow
{
    if (nkPrimaryShim !is null)
        nkPrimaryShim.beginTxBatch();
}

/// Closes the window above; the last close flushes the batch.
extern (C) void netkraft_netdev_tx_end() @trusted @nogc nothrow
{
    if (nkPrimaryShim !is null)
        nkPrimaryShim.endTxBatch();
}

private void emitStatelessDropReply(ref PolicyState policy, const(ubyte)[] headView,
        size_t totalWireLen, ulong nowMs, ref NetdevClassifierStats stats, bool function(void*,
            const(ubyte)[]) @trusted @nogc nothrow txImmFn, bool function(void*,
            const(ubyte)[]) @trusted @nogc nothrow stageFn, void* ctx) @trusted @nogc nothrow
{
    ubyte[128] replyBuf;
    size_t synLen = 0;
    if (policy.synCookieEnabled)
    {
        synLen = buildStatelessSynCookieFrame(policy, headView, nowMs,
                replyBuf[0 .. SYN_COOKIE_FRAME_LEN]);
        if (synLen > 0 && txImmFn(ctx, replyBuf[0 .. synLen]))
            stats.synCookieTxImmediate++;
    }
    if (synLen == 0 && policy.quicEnabled)
    {
        immutable size_t retryLen = buildStatelessQuicRetryFrame(policy,
                headView, nowMs, replyBuf[], totalWireLen);
        if (retryLen > 0)
        {
            if (retryLen <= TX_IMMEDIATE_MAX_BYTES)
            {
                if (txImmFn(ctx, replyBuf[0 .. retryLen]))
                    stats.quicRetryTxImmediate++;
            }
            else
                stageFn(ctx, replyBuf[0 .. retryLen]);
        }
    }
}

/// Derives the TX partial-checksum geometry of one staged frame the
/// way the ENA submit classifier parses it: Ethernet type, then the
/// IPv4 header length, then the transport checksum field offset.
/// Returns false when the frame is not an IPv4 TCP or UDP frame.
/// csumStart is the transport header offset within the frame data;
/// csumOffset is the distance from csumStart to the checksum field.
/// [Ticket f68a61f8b4]
private bool partialCsumGeometry(const(ubyte)[] frame, out ushort csumStart, out ushort csumOffset) pure @safe @nogc nothrow
{
    if (frame.length < 14)
        return false;
    size_t l3Off = 14;
    uint ethType = (cast(uint) frame[12] << 8) | cast(uint) frame[13];
    if (ethType == 0x8100)
    {
        if (frame.length < 18)
            return false;
        ethType = (cast(uint) frame[16] << 8) | cast(uint) frame[17];
        l3Off = 18;
    }
    if (ethType != 0x0800)
        return false;
    if (frame.length < l3Off + 20)
        return false;
    ubyte proto = frame[l3Off + 9];
    if (proto != 6 && proto != 17)
        return false;
    immutable size_t ihl = cast(size_t)(frame[l3Off] & 0x0F) * 4;
    if (ihl < 20 || l3Off + ihl > frame.length)
        return false;
    // The checksum range must start inside a complete transport header:
    // 20 bytes for TCP, 8 bytes for UDP. [Ticket f68a61f8b4]
    immutable size_t thlen = proto == 6 ? 20 : 8;
    if (l3Off + ihl + thlen > frame.length)
        return false;
    csumStart = cast(ushort)(l3Off + ihl);
    csumOffset = proto == 6 ? 16 : 6;
    return true;
}

/// Derives the header span a GSO device copies into each cut segment:
/// Ethernet (VLAN included), IPv4 with options, and TCP with options.
/// Returns 0 when the frame is not an IPv4 TCP frame, which is also
/// the driver-side reject rule. [Ticket 81e97e63fb]
private ushort gsoHeaderLen(const(ubyte)[] frame) pure @safe @nogc nothrow
{
    ushort csumStart;
    ushort csumOffset;
    if (!partialCsumGeometry(frame, csumStart, csumOffset) || csumOffset != 16)
        return 0;
    immutable size_t l4Off = csumStart;
    immutable size_t tcphlen = cast(size_t)(frame[l4Off + 12] >> 4) * 4;
    if (tcphlen < 20 || l4Off + tcphlen > frame.length)
        return 0;
    return cast(ushort)(l4Off + tcphlen);
}

/// Reports true when a TX status only says "the driver ring is full":
/// no SUCCESS bit, -EAGAIN, or -EBUSY (ENA TX ring or bounce pool full).
/// These mean the same buffer can go through on a later flush. Any other
/// negative status is a hard driver error, so the caller must release the
/// buffer it submitted. [Ticket 0ebbf564fa, 8d296d1753]
private bool isTxRetryable(int rc) pure @safe @nogc nothrow
{
    return rc >= 0 || rc == cast(int) NetdevStatus.errAgain || rc == cast(int) NetdevStatus.errBusy;
}

/// Outcome of one TX submit attempt. See NetdevQueueT.flushTx.
/// [Ticket 0ebbf564fa]
private enum TxSubmit
{
    accepted,
    retryable,
    hardError,
}

private bool pushClassifiedRx(size_t RingCap)(ref TieredRxRings!RingCap rxRings,
        ref NetdevClassifierStats stats, ref bool ioError, bool hasPolicy,
        RxTier tier, const(ubyte)[] view, ulong ts, ushort pktFlags = 0) @safe @nogc nothrow
{
    if (rxRings.push(tier, view, ts, 0, pktFlags))
    {
        stats.rxRingCopies++;
        stats.rxAdmittedByTier[tier]++;
        return true;
    }
    stats.rxDroppedRingFull[tier]++;
    if (!hasPolicy)
        ioError = true;
    return false;
}

/// Queue handle pinned to one device queue id. TX staging, flush,
/// immediate send, and teardown serialize on a per-handle gate
/// (txGate), so more than one thread may drive the TX side of one
/// handle: a pump round and a syscall thread, or several shards that
/// share a queue. [Ticket d9e9369b56] RX polling stays single-owner:
/// one thread drives pollRxDirect per handle, as before.
struct NetdevQueueT(size_t RingCap = DEFAULT_RING_CAPACITY)
{
@safe @nogc nothrow:
    private UkNetdevOps ops;
    private UkNetdevInfo devInfo;
    private UkAllocator txAlloc;
    private PlatformClock clock;
    private TieredRxRings!RingCap rxRings;
    // Ticket 8544104a75: TX staging holds driver buffers, not bytes.
    // A staged frame is copied into its netbuf once; the flush only
    // submits the pointer, so no second copy runs.
    private UkNetbuf*[RingCap] txQ;
    private size_t txHead;
    private size_t txCount;
    // Ticket d9e9369b56: TX gate. Without it two threads could pop
    // the same head slot: the first read a null the second's pop
    // left behind and handed NULL to the driver, tripping its
    // non-null assert. One lock word, 0 free / 1 held.
    private size_t txGate;
    private bool txNullTripReported;
    private PolicyState* policy;
    private size_t maxInspectPerPoll;
    private NetdevClassifierStats classifierStats;
    private ushort qid;
    private ulong lastRxTsNs;
    private bool ioError;
    private bool bound;
    private bool kickUnsupported; // txKickFn answered an error once

    /// Rings the queue's doorbell once after a submitted batch, on a
    /// deferred-notify driver; no-ops when the driver notifies per
    /// submit (null txKickFn or one error answer). [Ticket 9708d7c1cd]
    private void kickTx() @trusted
    {
        if (ops.txKickFn is null || kickUnsupported)
            return;
        if (ops.txKickFn(ops.devHandle) != 0)
            kickUnsupported = true;
    }

    private void bindFromShim(UkNetdevOps driverOps, UkNetdevInfo info, UkAllocator txAllocator,
            PlatformClock clk, ushort queueId, PolicyState* p, size_t inspectLimit) @trusted
    {
        // A rebind over a live handle must release the buffers the
        // previous binding staged: the old ops table is the only one
        // that can free them. [Ticket 0ebbf564fa]
        drainTxQueue();
        ops = driverOps;
        devInfo = info;
        txAlloc = txAllocator;
        clock = clk;
        rxRings.reset();
        rxRings.setWeights(rxRings.DEFAULT_HIGH_WEIGHT,
                rxRings.DEFAULT_NORMAL_WEIGHT);
        policy = p;
        maxInspectPerPoll = inspectLimit;
        classifierStats = NetdevClassifierStats.init;
        qid = queueId;
        lastRxTsNs = 0;
        ioError = false;
        bound = true;
    }

    /// Tears the handle down: frees every staged TX buffer, clears the
    /// RX rings, and leaves the handle unbound. Call it when a queue
    /// goes away, so no driver buffer stays unreleased. stageTx and the
    /// poll paths refuse to run afterwards until the queue binds again.
    /// [Ticket 0ebbf564fa]
    void reset() @trusted
    {
        drainTxQueue();
        rxRings.reset();
        rxRings.setWeights(rxRings.DEFAULT_HIGH_WEIGHT,
                rxRings.DEFAULT_NORMAL_WEIGHT);
        classifierStats = NetdevClassifierStats.init;
        lastRxTsNs = 0;
        ioError = false;
        bound = false;
    }

    /// Returns true after bindQueue initializes this queue handle.
    bool isBound() const
    {
        return bound;
    }

    /// Returns the device queue index owned by this handle.
    ushort queueId() const
    {
        return qid;
    }

    /// Returns true when a hard RX driver status latched the sticky
    /// error flag on this queue. Transient drain ends never set it.
    /// [Ticket 57287a2053]
    bool hasIoError() const
    {
        return ioError;
    }

    /// Latches the sticky RX ioError on a hard driver status and
    /// prints the status once per latch. Transient drain ends never
    /// reach here. [Ticket 57287a2053]
    private void latchIoError(int rc) @trusted
    {
        if (!ioError)
            logRxIoError(rc);
        ioError = true;
    }

    /// Returns true when the bound device completes partial transport
    /// checksums on submit. bindFromShim copies the cached device
    /// features, so this answers from the one-time bring-up
    /// negotiation. [Ticket f68a61f8b4]
    bool supportsChecksumOffload() const
    {
        return (devInfo.features & UK_NETDEV_F_PARTIAL_CSUM) != 0;
    }

    /// Returns true when the bound device splits one large TCP frame
    /// at the reported segment size (TSO4), from the same one-time
    /// negotiation. [Ticket 81e97e63fb]
    bool supportsSegmentOffload() const
    {
        return (devInfo.features & UK_NETDEV_F_TSO4) != 0;
    }

    /// Attaches or detaches a private early-drop PolicyState owned solely by this queue.
    void attachPolicy(PolicyState* p) @trusted
    {
        policy = p;
    }

    /// Returns the attached PolicyState pointer, or null when inactive.
    const(PolicyState)* activePolicy() const
    {
        return policy;
    }

    /// Sets the RX inspection budget per poll cycle (0 restores default).
    void setInspectBudget(size_t budget)
    {
        maxInspectPerPoll = budget;
    }

    /// Returns the number of received packets waiting across all RX tiers.
    size_t rxPending() const
    {
        return rxRings.totalCount();
    }

    /// Returns the number of received packets waiting in one RX tier.
    size_t rxPendingTier(RxTier tier) const
    {
        return rxRings.count(tier);
    }

    /// Returns the number of outgoing packets waiting in the TX ring.
    size_t txPending() const
    {
        return txCountGet();
    }

    /// Returns classifier and ring counters for this queue.
    ref const(NetdevClassifierStats) stats() const return
    {
        return classifierStats;
    }

    /// Resets classifier and ring counters for this queue.
    void resetStats()
    {
        classifierStats = NetdevClassifierStats.init;
    }

    /// Pulls up to slots.length frames from the device into slots. One
    /// batch call through ops.rxBurstFn when present; otherwise per-packet
    /// pops with the same status rules. cap names the real capacity of the
    /// array behind slots, which may exceed slots.length: the batch path
    /// hands it to the shim so a burst can never run past that array.
    /// Delivered buffers stay owned by the caller until it frees each
    /// slot. ioError follows the three-way status rule: transient drain
    /// ends (empty ring, -EAGAIN, the underrun bit) stop the drain
    /// silently; hard statuses latch ioError. [Ticket 8544104a75,
    /// 57287a2053, f20b7138d2]
    private size_t pullRx(UkRxSlot[] slots, size_t cap, ref size_t inspected) @trusted
    {
        if (ops.rxBurstFn !is null)
        {
            UkRxEnd end;
            immutable int got = ops.rxBurstFn(ops.devHandle, qid, slots.ptr,
                    cast(int) slots.length, cast(int) cap, &end);
            // Ticket 57287a2053: the underrun report is transient -
            // the driver could not refill its buffers. It ends the
            // drain like an empty ring and never latches ioError.
            if (end.bad != 0)
            {
                immutable bool badFatal = end.rc < 0 ? end.pkt !is null
                    || !rxStatusTransient(end.rc) : (((end.rc & UK_NETDEV_STATUS_SUCCESS) != 0) != (end.pkt !is null)
                            || (end.pkt is null && end.rc != 0 && !rxStatusTransient(end.rc)));
                if (badFatal)
                    latchIoError(end.rc);
                if (end.pkt !is null && ops.freeNetbufFn !is null)
                    ops.freeNetbufFn(ops.devHandle, end.pkt);
            }
            immutable size_t delivered = got > 0 ? cast(size_t) got : 0;
            // Ticket 57287a2053: complete partial transport checksums
            // while the buffers are still owned here, before any
            // consumer copies or hashes the frame.
            foreach (i; 0 .. delivered)
            {
                ubyte sflags = slots[i].flags;
                completeRxPartialCsum(slots[i].data, slots[i].len, sflags);
                slots[i].flags = sflags;
            }
            inspected += delivered;
            return delivered;
        }

        size_t n = 0;
        foreach (ref UkRxSlot slot; slots)
        {
            UkNetbuf* pkt = null;
            int rc = ops.rxOneFn(ops.devHandle, qid, &pkt);
            // Ticket 57287a2053: same three-way RX status rule as
            // NetdevShim.pollRx.
            immutable bool success = rc >= 0 && (rc & UK_NETDEV_STATUS_SUCCESS) != 0;
            if (pkt !is null)
            {
                if (!success)
                {
                    latchIoError(rc); // buffer without SUCCESS
                    if (ops.freeNetbufFn !is null)
                        ops.freeNetbufFn(ops.devHandle, pkt);
                    break;
                }
                void* data = ops.netbufDataFn is null ? null : ops.netbufDataFn(pkt);
                ushort len = ops.netbufLengthFn is null ? 0 : ops.netbufLengthFn(pkt);
                ubyte flags = ops.netbufFlagsFn is null ? 0 : ops.netbufFlagsFn(pkt);
                completeRxPartialCsum(data, len, flags);
                slot = UkRxSlot(pkt, data, len, flags);
                n++;
                inspected++;
                if (rxStatusTransient(rc) || (rc & UK_NETDEV_STATUS_MORE) == 0)
                    break;
                continue;
            }
            if (success)
                latchIoError(rc); // SUCCESS without a buffer
            else if (rc != 0 && !rxStatusTransient(rc))
                latchIoError(rc); // hard error
            break;
        }
        return n;
    }

    /// One monotonic timestamp per burst chunk. Frames in a chunk are
    /// popped within the same short window; the model clock only needs
    /// per-call ordering, and lastRxTsNs keeps the sequence monotonic
    /// across calls. [Ticket 8544104a75]
    private ulong burstTimestamp() @trusted
    {
        immutable ulong ts = clock.monotonicNs();
        lastRxTsNs = ts > lastRxTsNs ? ts : lastRxTsNs;
        return lastRxTsNs;
    }

    /// Polls packets exclusively from queue qid up to an inspection budget.
    size_t pollRx(size_t maxBurst = DEFAULT_RX_BURST, size_t inspectBudget = 0) @trusted
    {
        // Either pop path is enough: the batch shim works without
        // rxOneFn, and pullRx falls back to rxOneFn without the shim.
        // [Ticket 0ebbf564fa]
        if (!bound || (ops.rxOneFn is null && ops.rxBurstFn is null))
            return 0;

        immutable bool hasPolicy = policy !is null;
        size_t budget = inspectBudget;
        if (budget == 0)
        {
            if (!hasPolicy)
                budget = maxBurst;
            else if (maxInspectPerPoll > 0)
                budget = maxInspectPerPoll;
            else
                budget = maxBurst > DEFAULT_RX_INSPECT_BUDGET ? maxBurst : DEFAULT_RX_INSPECT_BUDGET;
        }
        if (budget == 0)
            return 0;

        size_t received = 0;
        size_t inspected = 0;
        while (inspected < budget)
        {
            if (hasPolicy ? rxRings.allFull() : rxRings.tierFull(RxTier.normal))
                break;

            UkRxSlot[DEFAULT_RX_BURST] slots;
            size_t want = DEFAULT_RX_BURST;
            immutable size_t rem = budget - inspected;
            if (rem < want)
                want = rem;
            if (!hasPolicy)
            {
                immutable size_t avail = rxRings.available(RxTier.normal);
                if (avail < want)
                    want = avail;
            }
            if (want == 0)
                break;

            immutable size_t got = pullRx(slots[0 .. want], slots.length, inspected);
            immutable ulong ts = burstTimestamp();

            foreach (ref UkRxSlot slot; slots[0 .. got])
            {
                if (slot.data !is null && slot.len > 0 && slot.len <= MAX_PACKET_LEN)
                {
                    const(ubyte)[] view = (cast(const(ubyte)*) slot.data)[0 .. slot.len];
                    classifierStats.rxInspected++;

                    RxTier tier = RxTier.normal;
                    bool keep = true;
                    if (hasPolicy)
                    {
                        immutable size_t headLen = slot.len > DEFAULT_CLASSIFY_HEAD_BYTES
                            ? DEFAULT_CLASSIFY_HEAD_BYTES : slot.len;
                        immutable ClassifyVerdict v = classifyPacket(*policy,
                                view[0 .. headLen], slot.len, ts / 1_000_000UL);
                        if (v == ClassifyVerdict.drop)
                        {
                            keep = false;
                            classifierStats.rxClassifiedDrop++;
                            if (policy.loadLevel >= 2)
                                emitStatelessDropReply(*policy, view[0 .. headLen], view.length,
                                        ts / 1_000_000UL, classifierStats,
                                        &txImmediateQueue, &stageBatchedQueue, &this);
                        }
                        else
                            tier = tierForVerdict(v);
                    }

                    if (keep && pushClassifiedRx(rxRings, classifierStats,
                            ioError, hasPolicy, tier, view, ts, slot.flags))
                        received++;
                }
                else
                    classifierStats.rxClassifiedDrop++;

                if (ops.freeNetbufFn !is null)
                    ops.freeNetbufFn(ops.devHandle, slot.pkt);
            }

            if (got < want)
                break;
        }
        return received;
    }

    /// Sink for direct RX delivery: consumes one frame while the
    /// driver buffer is still live, before it returns to the device.
    /// Returning false pauses the poll: the frames already pulled in
    /// this burst still go to the ring for a later pass, and the rest
    /// wait in the device ring.
    alias RxSinkFn = bool function(void* ctx, const(ubyte)[] frame, ulong tsNs, bool hwCsumValid) @trusted;

    /// Polls and hands frames straight to sink, skipping the staging
    /// ring copy and the second copy out of it: the sink reads the
    /// driver buffer in place. Valid only for queues with no DDoS
    /// policy attached; with one attached this degrades to the
    /// staged pollRx path, so classification can never be bypassed.
    /// The frame view dies when sink returns. [Ticket 8544104a75]
    size_t pollRxDirect(RxSinkFn sink, void* ctx, size_t maxBurst = DEFAULT_RX_BURST) @trusted
    {
        if (!bound || sink is null || (ops.rxOneFn is null && ops.rxBurstFn is null))
            return 0;
        if (policy !is null)
            return pollRx(maxBurst);

        size_t want = maxBurst > DEFAULT_RX_BURST ? DEFAULT_RX_BURST : maxBurst;
        // A paused or short burst stages the frames it already holds in
        // the normal tier. Never pull more frames than that tier can
        // hold: a staging push that fails sets a sticky ioError, so the
        // burst size must follow the ring, exactly as pollRx does.
        // [Ticket 0ebbf564fa]
        immutable size_t avail = rxRings.available(RxTier.normal);
        if (avail < want)
            want = avail;
        if (want == 0)
            return 0;

        UkRxSlot[DEFAULT_RX_BURST] slots;
        size_t inspected = 0;
        immutable size_t got = pullRx(slots[0 .. want], slots.length, inspected);
        immutable ulong ts = burstTimestamp();

        size_t received = 0;
        size_t i = 0;
        while (i < got)
        {
            auto sp = &slots[i];
            if (sp.data is null || sp.len == 0 || sp.len > MAX_PACKET_LEN)
            {
                classifierStats.rxClassifiedDrop++;
                if (ops.freeNetbufFn !is null)
                    ops.freeNetbufFn(ops.devHandle, sp.pkt);
                i++;
                continue;
            }
            classifierStats.rxInspected++;
            const(ubyte)[] view = (cast(const(ubyte)*) sp.data)[0 .. sp.len];
            immutable bool keep = sink(ctx, view, ts, (sp.flags & UK_NETBUF_F_DATA_VALID) != 0);
            if (ops.freeNetbufFn !is null)
                ops.freeNetbufFn(ops.devHandle, sp.pkt);
            // The frame is consumed either way: a pause stop happens
            // after this delivery, when the sink's own output stalled.
            classifierStats.rxAdmittedByTier[RxTier.normal]++;
            received++;
            i++; // consumed: it never goes to the staging ring
            if (!keep)
                break; // paused: the rest of the burst stages below
        }

        // Paused or short: stage the frames this burst already holds
        // so they keep their order and reach the caller on the next
        // ring drain, exactly as the staged path queued them before.
        foreach (ref UkRxSlot rest; slots[i .. got])
        {
            if (rest.data is null || rest.len == 0 || rest.len > MAX_PACKET_LEN)
            {
                classifierStats.rxClassifiedDrop++;
                if (ops.freeNetbufFn !is null)
                    ops.freeNetbufFn(ops.devHandle, rest.pkt);
                continue;
            }
            const(ubyte)[] view = (cast(const(ubyte)*) rest.data)[0 .. rest.len];
            pushClassifiedRx(rxRings, classifierStats, ioError, false,
                    RxTier.normal, view, ts, rest.flags);
            if (ops.freeNetbufFn !is null)
                ops.freeNetbufFn(ops.devHandle, rest.pkt);
        }
        return received;
    }

    private static bool txImmediateQueue(void* ctx, const(ubyte)[] pkt) @trusted @nogc nothrow
    {
        return (cast(NetdevQueueT!RingCap*) ctx).txImmediate(pkt);
    }

    private static bool stageBatchedQueue(void* ctx, const(ubyte)[] pkt) @trusted @nogc nothrow
    {
        return (cast(NetdevQueueT!RingCap*) ctx).stageTxBatched(pkt);
    }

    /// Pops one received packet into dst using the tier scheduler.
    bool recvPacket(ubyte[] dst, out size_t outLen, out ulong tsNs)
    {
        return rxRings.popCopy(dst, outLen, tsNs);
    }

    /// Pops one received packet into dst and reports its tier.
    bool recvPacketTiered(ubyte[] dst, out size_t outLen, out ulong tsNs, out RxTier outTier)
    {
        return rxRings.popCopy(dst, outLen, tsNs, outTier);
    }

    /// Pops one received packet into dst and reports true when the
    /// device flagged the buffer hardware-validated (DATA_VALID). The
    /// stack skips redundant software checksum verifies on such frames.
    /// [Ticket f68a61f8b4]
    bool recvPacketChecked(ubyte[] dst, out size_t outLen, out ulong tsNs, out bool hwCsumValid)
    {
        ushort flags;
        RxTier ignoredTier;
        if (!rxRings.popCopyChecked(dst, outLen, tsNs, ignoredTier, flags))
            return false;
        hwCsumValid = (flags & UK_NETBUF_F_DATA_VALID) != 0;
        return true;
    }

    /// Builds one driver buffer for a frame: allocate, one block copy,
    /// set length, and attach offload metadata - partial-checksum
    /// geometry when the frame carries a seed, GSO geometry when the
    /// frame carries a GSO mark. The staged queue and the immediate
    /// path share this builder. [Ticket 8544104a75, 81e97e63fb]
    private UkNetbuf* buildNetbuf(const(ubyte)[] pktSlice, const ref TxOffload offload) @trusted
    {
        if (!bound || ops.allocNetbufFn is null)
            return null;

        UkNetbuf* nb = ops.allocNetbufFn(ops.devHandle, txAlloc.rawHandle(),
                pktSlice.length, devInfo.nbEncapTx, devInfo.ioAlign);
        if (nb is null)
            return null;

        void* data = ops.netbufDataFn is null ? null : ops.netbufDataFn(nb);
        if (data is null || ops.netbufSetLengthFn is null)
        {
            if (ops.freeNetbufFn !is null)
                ops.freeNetbufFn(ops.devHandle, nb);
            return null;
        }
        ubyte* dst = cast(ubyte*) data;
        // Ticket 8544104a75: one block copy replaces the scalar loop.
        dst[0 .. pktSlice.length] = pktSlice[0 .. pktSlice.length];
        ops.netbufSetLengthFn(nb, cast(ushort) pktSlice.length);

        // Ticket f68a61f8b4: a staged frame marked csumSeed carries a
        // partial transport checksum. Ask the device to complete it by
        // setting the netbuf flag plus the checksum range geometry,
        // parsed from the built headers like the driver classifies it.
        if (offload.partialCsum && supportsChecksumOffload() && ops.netbufSetPartialCsumFn !is null)
        {
            ushort csumStart;
            ushort csumOffset;
            if (partialCsumGeometry(pktSlice, csumStart, csumOffset))
                ops.netbufSetPartialCsumFn(nb, csumStart, csumOffset);
        }
        // Ticket 81e97e63fb: a GSO frame tells the device the header
        // span to copy per cut segment and the segment payload size.
        // stageTx rejects a GSO mark unless TSO4 was negotiated and
        // the geometry parses, so no capability test runs here.
        if (offload.gsoTcp4 && ops.netbufSetGsoFn !is null)
            ops.netbufSetGsoFn(nb, gsoHeaderLen(pktSlice), offload.gsoSize);
        return nb;
    }

    private UkNetbuf* buildNetbuf(const(ubyte)[] pktSlice, const ubyte offloadFlags) @trusted
    {
        TxOffload offload;
        offload.partialCsum = (offloadFlags & UK_NETBUF_F_PARTIAL_CSUM) != 0;
        return buildNetbuf(pktSlice, offload);
    }

    private bool transmitImmediateSlice(const(ubyte)[] pktSlice, const ubyte offloadFlags = 0) @trusted
    {
        if (!bound || ops.txOneFn is null)
            return false;

        UkNetbuf* nb = buildNetbuf(pktSlice, offloadFlags);
        if (nb is null)
            return false;

        // One submitter at a time on this queue, same rule as the
        // flush loop. [Ticket d9e9369b56]
        lockTx();
        int rc = ops.txOneFn(ops.devHandle, qid, nb);
        immutable bool ok = rc >= 0 && (rc & UK_NETDEV_STATUS_SUCCESS) != 0;
        if (ok)
            kickTx();
        unlockTx();
        if (ok)
            return true;

        if (ops.freeNetbufFn !is null)
            ops.freeNetbufFn(ops.devHandle, nb);
        return false;
    }

    /// Sends a small (<= 96 byte) control packet directly on qid.
    bool txImmediate(const(ubyte)[] pkt) @trusted
    {
        if (!bound || pkt.length == 0 || pkt.length > TX_IMMEDIATE_MAX_BYTES)
        {
            lockTx();
            classifierStats.txImmediateFailed++;
            unlockTx();
            return false;
        }
        if (!transmitImmediateSlice(pkt))
        {
            lockTx();
            classifierStats.txImmediateFailed++;
            unlockTx();
            return false;
        }
        lockTx();
        classifierStats.txImmediateSent++;
        unlockTx();
        return true;
    }

    /// Stages an outgoing packet on qid. The frame is copied into a
    /// pooled driver buffer once here (ticket 8544104a75); the flush
    /// submits the buffer pointer, so no second copy runs. csumSeed
    /// marks a frame whose transport checksum field holds a partial seed
    /// for the device to complete on submit. [Ticket f68a61f8b4]
    bool stageTx(const(ubyte)[] pkt, const bool csumSeed = false) @trusted
    {
        TxOffload offload;
        offload.partialCsum = csumSeed;
        return stageTx(pkt, offload);
    }

    /// Stages an outgoing packet with an explicit offload description
    /// (ticket 81e97e63fb). A GSO mark needs four proofs: the device
    /// negotiated TSO4, the ops table can mark buffers, the segment
    /// size is set, and the frame parses as IPv4/TCP within
    /// GSO_FRAME_MAX. A refused frame stays for the caller to send
    /// through the software segmentation path.
    bool stageTx(const(ubyte)[] pkt, const TxOffload offload) @trusted
    {
        if (!bound || pkt.length == 0)
            return false;
        if (offload.gsoTcp4)
        {
            immutable ushort gsoHdr = gsoHeaderLen(pkt);
            if (!supportsSegmentOffload() || ops.netbufSetGsoFn is null
                    || offload.gsoSize < 64 || pkt.length > GSO_FRAME_MAX
                    || gsoHdr == 0 || pkt.length <= gsoHdr
                    || (offload.partialCsum && ops.netbufSetPartialCsumFn is null))
                return false;
        }
        else if (pkt.length > MAX_PACKET_LEN)
            return false;
        if (txCountGet() >= RingCap)
            return false;
        UkNetbuf* nb = buildNetbuf(pkt, offload);
        if (nb is null)
            return false;
        // Stage under the TX gate: the tail slot and the count move
        // together, so a concurrent flush never sees a counted slot
        // without its buffer. [Ticket d9e9369b56]
        lockTx();
        if (txCount >= RingCap)
        {
            unlockTx();
            freeNetbuf(nb);
            return false;
        }
        txQ[(txHead + txCount) % RingCap] = nb;
        txCountPut(txCount + 1);
        unlockTx();
        return true;
    }

    /// Stages an outgoing packet slice, flushing a full queue first.
    bool stageTxBatched(const(ubyte)[] pkt, const bool csumSeed = false) @trusted
    {
        if (txCountGet() >= RingCap)
        {
            if (flushTx(RingCap) == 0)
                return false;
        }
        return stageTx(pkt, csumSeed);
    }

    /// Stages an offload-described slice, flushing a full queue
    /// first. [Ticket 81e97e63fb]
    bool stageTxBatched(const(ubyte)[] pkt, const TxOffload offload) @trusted
    {
        if (txCountGet() >= RingCap)
        {
            if (flushTx(RingCap) == 0)
                return false;
        }
        return stageTx(pkt, offload);
    }

    /// Stages a GSO TCP frame: the buffer carries the GSO mark and
    /// the segment size so the device cuts it into gsoSize segments
    /// on submit. Refused without a negotiated TSO4 device. Named
    /// separately so queue types without segmentation offload still
    /// compile in the shard staging template. [Ticket 81e97e63fb]
    bool stageTxGso(const(ubyte)[] pkt, const bool csumSeed, const ushort gsoSize) @trusted
    {
        TxOffload offload;
        offload.partialCsum = csumSeed;
        offload.gsoTcp4 = true;
        offload.gsoSize = gsoSize;
        return stageTxBatched(pkt, offload);
    }

    /// Flushes every staged TX packet on qid in one batch.
    size_t flushAllTx() @trusted
    {
        immutable size_t pending = txCountGet();
        if (pending == 0)
            return 0;
        return flushTx(pending);
    }

    /// Takes the per-handle TX gate. [Ticket d9e9369b56] Terminal
    /// lock: no netkraft lock is ever taken while the gate is held,
    /// so it cannot extend any lock order. It serializes staging,
    /// flush, immediate send, and teardown, and every driver submit:
    /// one device queue takes one submitter at a time.
    private void lockTx() @trusted
    {
        import core.atomic : cas;

        size_t spins = 0;
        while (!cas(&txGate, 0UL, 1UL))
        {
            if (++spins >= 64)
            {
                spins = 0;
                version (Unikraft)
                    netkraft_uk_sched_yield();
                else
                    sched_yield();
            }
        }
    }

    private void unlockTx() @trusted
    {
        import core.atomic : MemoryOrder, atomicStore;

        atomicStore!(MemoryOrder.rel)(txGate, 0UL);
    }

    // txCount is mutated only under the TX gate, but advisory reads
    // run before the gate (fullness checks, flush sizing), so every
    // access crosses the gate boundary atomically. [Ticket
    // d9e9369b56]
    private size_t txCountGet() const @trusted
    {
        import core.atomic : MemoryOrder, atomicLoad;

        return atomicLoad!(MemoryOrder.raw)(txCount);
    }

    private void txCountPut(size_t v) @trusted
    {
        import core.atomic : MemoryOrder, atomicStore;

        atomicStore!(MemoryOrder.raw)(txCount, v);
    }

    /// Checks the TX ring invariant: every slot inside the occupied
    /// window holds a buffer, every slot outside it is null. Debug
    /// tripwire for tests and bring-up checks. [Ticket d9e9369b56]
    bool checkTxInvariants() const
    {
        foreach (i; 0 .. RingCap)
        {
            const size_t slot = (txHead + i) % RingCap;
            if (i < txCount)
            {
                if (txQ[slot] is null)
                    return false;
            }
            else if (txQ[slot]!is null)
                return false;
        }
        return true;
    }

    /// Flushes up to maxBurst staged TX packets on qid. A staged
    /// buffer is already built: submit only. Three driver answers exist:
    /// accepted (the SUCCESS bit is set), retryable (no SUCCESS bit, or
    /// -EAGAIN: the driver ring is full), and hard error (any other
    /// negative status). An accepted buffer leaves the queue. A
    /// retryable buffer stays for a later flush, as the byte-ring path
    /// left it. A hard-error buffer is popped and freed and sets
    /// ioError, so one rejected frame cannot strand the queue.
    /// [Ticket 8544104a75, 0ebbf564fa]
    size_t flushTx(size_t maxBurst = DEFAULT_TX_BURST) @trusted
    {
        if (!bound || ops.txOneFn is null)
            return 0;

        size_t sent = 0;
        size_t tried = 0;
        lockTx();
        while (tried < maxBurst && txCount > 0)
        {
            UkNetbuf* nb = txQ[txHead];
            if (nb is null)
            {
                // Tripwire for the invariant this ticket guards: an
                // occupied slot with no buffer behind it. Skip the
                // slot instead of handing NULL to the driver, and
                // report once so the abort cannot mask the
                // diagnosis. [Ticket d9e9369b56]
                if (!txNullTripReported)
                {
                    txNullTripReported = true;
                    logTxNullTrip(qid);
                }
                popTxHead();
                tried++;
                continue;
            }
            immutable int rc = ops.txOneFn(ops.devHandle, qid, nb);
            tried++;
            if (rc >= 0 && (rc & UK_NETDEV_STATUS_SUCCESS) != 0)
            {
                // The driver owns the accepted buffer: pop only.
                popTxHead();
                sent++;
                continue;
            }
            if (isTxRetryable(rc))
                break;
            // Hard driver error: the buffer is still ours. Pop it and
            // free it, then keep draining the frames behind it.
            ioError = true;
            popTxHead();
            freeNetbuf(nb);
        }
        // One doorbell per submitted batch on a deferred-notify
        // driver, issued under txGate so kickUnsupported stays safe.
        // [Ticket 9708d7c1cd]
        if (sent > 0)
            kickTx();
        unlockTx();
        return sent;
    }

    /// Frees one driver buffer the queue no longer owns.
    private void freeNetbuf(UkNetbuf* nb) @trusted
    {
        if (nb !is null && ops.freeNetbufFn !is null)
            ops.freeNetbufFn(ops.devHandle, nb);
    }

    /// Removes the head buffer from txQ. The caller frees the buffer
    /// itself, so a driver that already took it is not freed twice.
    private void popTxHead()
    {
        txQ[txHead] = null;
        txHead = (txHead + 1) % RingCap;
        txCountPut(txCount - 1);
    }

    /// Drains txQ and frees every staged buffer the driver never took.
    /// It also runs without a free op: then the pointers are dropped so
    /// a later pass cannot hand the same buffer out twice.
    private void drainTxQueue() @trusted
    {
        lockTx();
        while (txCount > 0)
        {
            UkNetbuf* nb = txQ[txHead];
            popTxHead();
            freeNetbuf(nb);
        }
        txQ[] = null;
        txHead = 0;
        txCountPut(0);
        unlockTx();
    }
}

/// Queue handle with the TX gate from [Ticket d9e9369b56]: several
/// threads may stage, flush, and tear down one handle; RX polling
/// stays single-owner.
alias NetdevQueue = NetdevQueueT!DEFAULT_RING_CAPACITY;

unittest
{
    import core.stdc.stdlib : malloc, free;

    struct MockNetbuf
    {
        void* data;
        void* allocation;
        ushort len;
    }

    struct MockLoopbackDev
    {
        UkHwAddr mac;
        ushort mtu = 1500;
        ushort rxQueues;
        ushort txQueues;
        uint rxQueueMask;
        uint txQueueMask;
        void*[2] rxqAlloc;
        void*[2] txqAlloc;
        bool configured;
        bool started;
        PacketRing!8[2] wire;
    }

    static int mockInfoGet(void* dev, UkNetdevInfo* info) @system @nogc nothrow
    {
        info.maxRxQueues = 2;
        info.maxTxQueues = 2;
        info.maxMtu = 1500;
        info.nbEncapTx = 0;
        info.nbEncapRx = 0;
        info.ioAlign = 8;
        return 0;
    }

    static int mockConfigure(void* dev, const(UkNetdevConf)* conf) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        if (conf.nbRxQueues == 0 || conf.nbRxQueues > 2 || conf.nbTxQueues == 0
                || conf.nbTxQueues > 2)
            return NetdevStatus.errInvalid;
        m.rxQueues = conf.nbRxQueues;
        m.txQueues = conf.nbTxQueues;
        m.configured = true;
        return 0;
    }

    static int mockRxqConf(void* dev, ushort qid, ushort nbDesc, void* allocator) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        if (qid >= m.rxQueues || qid >= 2)
            return NetdevStatus.errInvalid;
        m.rxQueueMask |= 1u << qid;
        m.rxqAlloc[qid] = allocator;
        return 0;
    }

    static int mockTxqConf(void* dev, ushort qid, ushort nbDesc, void* allocator) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        if (qid >= m.txQueues || qid >= 2)
            return NetdevStatus.errInvalid;
        m.txQueueMask |= 1u << qid;
        m.txqAlloc[qid] = allocator;
        return 0;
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

    static int mockHwaddrGet(void* dev, UkHwAddr* address) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        *address = m.mac;
        return 1;
    }

    static ushort mockMtuGet(void* dev) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        return m.mtu;
    }

    static UkNetbuf* mockAllocNetbuf(void* dev, void* allocator, size_t len,
            ushort headroom, ushort alignment) @system @nogc nothrow
    {
        auto nb = cast(MockNetbuf*) malloc(MockNetbuf.sizeof);
        if (nb is null)
            return null;
        void* raw = malloc(len + headroom);
        if (raw is null)
        {
            free(nb);
            return null;
        }
        nb.data = (cast(ubyte*) raw) + headroom;
        nb.allocation = raw;
        nb.len = 0;
        return cast(UkNetbuf*) nb;
    }

    static void* mockNetbufData(UkNetbuf* pkt) @system @nogc nothrow
    {
        return (cast(MockNetbuf*) pkt).data;
    }

    static ushort mockNetbufLength(UkNetbuf* pkt) @system @nogc nothrow
    {
        return (cast(MockNetbuf*) pkt).len;
    }

    static void mockSetNetbufLength(UkNetbuf* pkt, ushort len) @system @nogc nothrow
    {
        (cast(MockNetbuf*) pkt).len = len;
    }

    static void mockFreeNetbuf(void* dev, UkNetbuf* pkt) @system @nogc nothrow
    {
        if (pkt !is null)
        {
            free((cast(MockNetbuf*) pkt).allocation);
            free(cast(MockNetbuf*) pkt);
        }
    }

    static int mockTxOne(void* dev, ushort qid, UkNetbuf* pkt) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        void* data = pkt is null ? null : mockNetbufData(pkt);
        if (!m.started || data is null || qid >= m.txQueues || qid >= 2)
            return NetdevStatus.errInvalid;
        const(ubyte)[] view = (cast(const(ubyte)*) data)[0 .. mockNetbufLength(pkt)];
        if (!m.wire[qid].push(view, 0, 0))
            return NetdevStatus.errAgain;
        mockFreeNetbuf(dev, pkt);
        return UK_NETDEV_STATUS_SUCCESS;
    }

    static int mockRxOne(void* dev, ushort qid, UkNetbuf** pkt) @system @nogc nothrow
    {
        auto m = cast(MockLoopbackDev*) dev;
        if (!m.started || qid >= m.rxQueues || qid >= 2 || m.wire[qid].empty())
            return 0;
        size_t idx;
        if (!m.wire[qid].acquireRead(idx))
            return 0;
        const view = m.wire[qid].constSlotAt(idx).constSlice();
        UkNetbuf* nb = mockAllocNetbuf(dev, null, view.length, 0, 0);
        if (nb is null)
            return NetdevStatus.errNomem;
        (cast(ubyte*) mockNetbufData(nb))[0 .. view.length] = view[];
        mockSetNetbufLength(nb, cast(ushort) view.length);
        m.wire[qid].releaseRead();
        *pkt = nb;
        return m.wire[qid].empty() ? UK_NETDEV_STATUS_SUCCESS
            : (UK_NETDEV_STATUS_SUCCESS | UK_NETDEV_STATUS_MORE);
    }

    static int mockRxError(void* dev, ushort qid, UkNetbuf** pkt) @system @nogc nothrow
    {
        return NetdevStatus.errIo;
    }

    MockLoopbackDev mockDev;
    mockDev.mac.addrBytes = [0x02, 0x00, 0x00, 0x11, 0x22, 0x33];

    UkNetdevOps ops;
    () @trusted {
        ops.devHandle = &mockDev;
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
        ops.netbufDataFn = &mockNetbufData;
        ops.netbufLengthFn = &mockNetbufLength;
        ops.netbufSetLengthFn = &mockSetNetbufLength;
        ops.freeNetbufFn = &mockFreeNetbuf;
    }();

    MockLoopbackDev invalidDev;
    UkNetdevOps invalidOps = ops;
    () @trusted { invalidOps.devHandle = &invalidDev; }();
    auto invalidShim = NetdevShim.create(invalidOps,
            UkAllocator.createDefault(), PlatformClock.createDefault());
    assert(!invalidShim.init(64, 64, 3, 3));
    assert(!invalidDev.configured);

    auto shim = NetdevShim.create(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert(!shim.isStarted());
    assert(shim.init(64, 64, 2, 2));
    assert(mockDev.rxQueueMask == 0x3 && mockDev.txQueueMask == 0x3);
    assert(shim.macAddress() == [0x02, 0x00, 0x00, 0x11, 0x22, 0x33]);
    assert(shim.mtu() == 1500);

    // Staging before start must fail.
    static immutable ubyte[14] frame = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x11, 0x22, 0x33,
        0x08, 0x06
    ];
    assert(!shim.stageTx(frame[]));

    assert(shim.start());
    assert(shim.isStarted());
    assert(shim.stageTx(frame[]));
    assert(shim.stageTx(frame[]));
    assert(shim.txPending() == 2);

    assert(shim.flushTx(16) == 2);
    assert(mockDev.txQueueMask == 0x3);
    assert(shim.txPending() == 0);

    assert(shim.pollRx(16) == 2);
    assert(shim.rxPending() == 2);

    ubyte[64] rxBuf;
    size_t rxLen;
    ulong rxTs;
    assert(shim.recvPacket(rxBuf[], rxLen, rxTs));
    assert(rxLen == 14);
    assert(rxTs > 0);
    assert(rxBuf[0 .. 14] == frame[]);
    assert(shim.recvPacket(rxBuf[], rxLen, rxTs));
    assert(rxLen == 14 && rxBuf[0 .. 14] == frame[]);
    assert(shim.rxPending() == 0);
    assert(!shim.hasIoError());

    // Per-queue pools: bound queues get their own allocator handle at
    // configure time; unbound queues fall back to the shim allocator.
    auto defaultAlloc = UkAllocator.createDefault();
    auto poolA = () @trusted {
        UkAllocOps o;
        o.ctx = cast(void*) 0xA0;
        return UkAllocator.fromOps(o);
    }();
    auto poolB = () @trusted {
        UkAllocOps o;
        o.ctx = cast(void*) 0xB0;
        return UkAllocator.fromOps(o);
    }();
    void* hA = () @trusted { return cast(void*) 0xA0; }();
    void* hB = () @trusted { return cast(void*) 0xB0; }();
    void* hDefault = () @trusted { return defaultAlloc.rawHandle(); }();

    MockLoopbackDev poolDev;
    UkNetdevOps poolDevOps = ops;
    () @trusted { poolDevOps.devHandle = &poolDev; }();
    auto poolShim = NetdevShim.create(poolDevOps, defaultAlloc, PlatformClock.createDefault());
    assert(poolShim.bindRxQueuePool(0, poolA));
    assert(poolShim.bindRxQueuePool(1, poolB));
    assert(poolShim.bindTxQueuePool(1, poolB));
    assert(!poolShim.bindRxQueuePool(MAX_QUEUE_SLOTS, poolA));
    assert(poolShim.init(64, 64, 2, 2));
    assert(poolDev.rxqAlloc[0] == hA);
    assert(poolDev.rxqAlloc[1] == hB);
    assert(poolDev.txqAlloc[0] == hDefault);
    assert(poolDev.txqAlloc[1] == hB);
    assert(!poolShim.bindTxQueuePool(0, poolA));

    // Unbound shims keep using the shared default allocator for both paths.
    assert(shim.txPending() == 0);
    assert(shim.stageTx(frame[]));
    assert(shim.flushTx(16) == 1);

    () @trusted { ops.rxOneFn = &mockRxError; }();
    shim.setDriver(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert(shim.pollRx() == 0);
    assert(shim.hasIoError());

    shim.stop();
    assert(!shim.isStarted());
}

@("NetdevShim RX burst drain and batched TX flush preserve order and monotonic timestamps")
unittest
{
    import core.stdc.stdlib : free, malloc;

    struct BurstBuf
    {
        void* data;
        void* allocPtr;
        ushort len;
    }

    struct BurstDev
    {
        PacketRing!128[2] wire;
        size_t rxCalls;
        size_t txCalls;
        bool started;
    }

    static int bInfo(void* dev, UkNetdevInfo* info) @system @nogc nothrow
    {
        info.maxRxQueues = 2;
        info.maxTxQueues = 2;
        info.maxMtu = 1500;
        info.ioAlign = 8;
        return 0;
    }

    static int bConf(void* dev, const(UkNetdevConf)* conf) @system @nogc nothrow
    {
        return 0;
    }

    static int bStart(void* dev) @system @nogc nothrow
    {
        (cast(BurstDev*) dev).started = true;
        return 0;
    }

    static UkNetbuf* bAlloc(void* dev, void* allocator, size_t len, ushort head, ushort align_) @system @nogc nothrow
    {
        auto b = cast(BurstBuf*) malloc(BurstBuf.sizeof);
        void* raw = malloc(len + head);
        b.data = (cast(ubyte*) raw) + head;
        b.allocPtr = raw;
        b.len = 0;
        return cast(UkNetbuf*) b;
    }

    static void* bData(UkNetbuf* p) @system @nogc nothrow
    {
        return (cast(BurstBuf*) p).data;
    }

    static ushort bLen(UkNetbuf* p) @system @nogc nothrow
    {
        return (cast(BurstBuf*) p).len;
    }

    static void bSetLen(UkNetbuf* p, ushort len) @system @nogc nothrow
    {
        (cast(BurstBuf*) p).len = len;
    }

    static void bFree(void* dev, UkNetbuf* p) @system @nogc nothrow
    {
        if (p !is null)
        {
            free((cast(BurstBuf*) p).allocPtr);
            free(cast(BurstBuf*) p);
        }
    }

    static int bTx(void* dev, ushort qid, UkNetbuf* p) @system @nogc nothrow
    {
        auto d = cast(BurstDev*) dev;
        d.txCalls += 1;
        const(ubyte)[] view = (cast(const(ubyte)*) bData(p))[0 .. bLen(p)];
        if (!d.wire[qid].push(view, 0, 0))
            return NetdevStatus.errAgain;
        bFree(dev, p);
        return UK_NETDEV_STATUS_SUCCESS;
    }

    static int bRx(void* dev, ushort qid, UkNetbuf** pkt) @system @nogc nothrow
    {
        auto d = cast(BurstDev*) dev;
        d.rxCalls += 1;
        size_t idx;
        if (d.wire[qid].empty() || !d.wire[qid].acquireRead(idx))
            return 0;
        const view = d.wire[qid].constSlotAt(idx).constSlice();
        UkNetbuf* nb = bAlloc(dev, null, view.length, 0, 0);
        (cast(ubyte*) bData(nb))[0 .. view.length] = view[];
        bSetLen(nb, cast(ushort) view.length);
        d.wire[qid].releaseRead();
        *pkt = nb;
        return d.wire[qid].empty() ? UK_NETDEV_STATUS_SUCCESS
            : (UK_NETDEV_STATUS_SUCCESS | UK_NETDEV_STATUS_MORE);
    }

    BurstDev dev;
    UkNetdevOps ops;
    () @trusted {
        ops.devHandle = &dev;
        ops.infoGetFn = &bInfo;
        ops.configureFn = &bConf;
        ops.startFn = &bStart;
        ops.txOneFn = &bTx;
        ops.rxOneFn = &bRx;
        ops.allocNetbufFn = &bAlloc;
        ops.netbufDataFn = &bData;
        ops.netbufLengthFn = &bLen;
        ops.netbufSetLengthFn = &bSetLen;
        ops.freeNetbufFn = &bFree;
    }();

    auto shim = NetdevShim.create(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert(shim.init(64, 64, 2, 2));
    assert(shim.start());

    // 1. Stage > DEFAULT_RING_CAPACITY (70 > 64) frames via stageTxBatched and flushAllTx.
    ubyte[20] pkt;
    pkt[] = 0x55;
    foreach (i; 0 .. 70)
    {
        pkt[0] = cast(ubyte) i;
        assert(shim.stageTxBatched(pkt[]));
    }
    assert(shim.txPending() == 6); // first 64 auto-flushed on overflow
    assert(shim.flushAllTx() == 6);
    assert(shim.txPending() == 0);
    assert(dev.txCalls == 70);

    // 2. Drain full RX burst across both queues in order with monotonic timestamps.
    assert(shim.pollRx(64) == 64);
    assert(shim.rxPending() == 64);
    ubyte[32] rxBuf;
    size_t rxLen;
    ulong tsNs;
    ulong prevTs = 0;
    foreach (i; 0 .. 64)
    {
        assert(shim.recvPacket(rxBuf[], rxLen, tsNs));
        assert(rxLen == 20);
        assert(tsNs >= prevTs);
        prevTs = tsNs;
    }
    assert(shim.pollRx(64) == 6);
    foreach (i; 0 .. 6)
    {
        assert(shim.recvPacket(rxBuf[], rxLen, tsNs));
        assert(rxLen == 20 && tsNs >= prevTs);
        prevTs = tsNs;
    }
    assert(shim.rxPending() == 0);
}

@("NetdevQueueT pins one queue and its TX pool without cross-queue leakage")
unittest
{
    import core.stdc.stdlib : free, malloc;

    struct QBuf
    {
        void* data;
        void* allocPtr;
        void* poolCtx;
        ushort len;
    }

    struct QDev
    {
        PacketRing!16[2] rxWire;
        PacketRing!16[2] txWire;
        size_t[2] rxPolls;
        size_t[2] txCalls;
        void*[2] lastTxPool;
        bool started;
    }

    static int qInfo(void* dev, UkNetdevInfo* info) @system @nogc nothrow
    {
        info.maxRxQueues = 2;
        info.maxTxQueues = 2;
        info.maxMtu = 1500;
        info.ioAlign = 8;
        return 0;
    }

    static int qConf(void* dev, const(UkNetdevConf)* conf) @system @nogc nothrow
    {
        return (conf.nbRxQueues == 2 && conf.nbTxQueues == 2) ? 0 : NetdevStatus.errInvalid;
    }

    static int qStart(void* dev) @system @nogc nothrow
    {
        (cast(QDev*) dev).started = true;
        return 0;
    }

    static UkNetbuf* qAlloc(void* dev, void* allocator, size_t len, ushort head, ushort align_) @system @nogc nothrow
    {
        auto b = cast(QBuf*) malloc(QBuf.sizeof);
        void* raw = malloc(len + head);
        b.data = (cast(ubyte*) raw) + head;
        b.allocPtr = raw;
        b.poolCtx = allocator;
        b.len = 0;
        return cast(UkNetbuf*) b;
    }

    static void* qData(UkNetbuf* p) @system @nogc nothrow
    {
        return (cast(QBuf*) p).data;
    }

    static ushort qLen(UkNetbuf* p) @system @nogc nothrow
    {
        return (cast(QBuf*) p).len;
    }

    static void qSetLen(UkNetbuf* p, ushort len) @system @nogc nothrow
    {
        (cast(QBuf*) p).len = len;
    }

    static void qFree(void* dev, UkNetbuf* p) @system @nogc nothrow
    {
        if (p !is null)
        {
            free((cast(QBuf*) p).allocPtr);
            free(cast(QBuf*) p);
        }
    }

    static int qTx(void* dev, ushort qid, UkNetbuf* p) @system @nogc nothrow
    {
        auto d = cast(QDev*) dev;
        auto b = cast(QBuf*) p;
        if (!d.started || qid >= 2)
            return NetdevStatus.errInvalid;
        d.txCalls[qid] += 1;
        d.lastTxPool[qid] = b.poolCtx;
        const(ubyte)[] view = (cast(const(ubyte)*) b.data)[0 .. b.len];
        if (!d.txWire[qid].push(view, 0, 0))
            return NetdevStatus.errAgain;
        qFree(dev, p);
        return UK_NETDEV_STATUS_SUCCESS;
    }

    static int qRx(void* dev, ushort qid, UkNetbuf** pkt) @system @nogc nothrow
    {
        auto d = cast(QDev*) dev;
        if (!d.started || qid >= 2)
            return NetdevStatus.errInvalid;
        d.rxPolls[qid] += 1;
        size_t idx;
        if (d.rxWire[qid].empty() || !d.rxWire[qid].acquireRead(idx))
            return 0;
        const view = d.rxWire[qid].constSlotAt(idx).constSlice();
        UkNetbuf* nb = qAlloc(dev, null, view.length, 0, 0);
        (cast(ubyte*) qData(nb))[0 .. view.length] = view[];
        qSetLen(nb, cast(ushort) view.length);
        d.rxWire[qid].releaseRead();
        *pkt = nb;
        return d.rxWire[qid].empty() ? UK_NETDEV_STATUS_SUCCESS
            : (UK_NETDEV_STATUS_SUCCESS | UK_NETDEV_STATUS_MORE);
    }

    QDev dev;
    UkNetdevOps ops;
    () @trusted {
        ops.devHandle = &dev;
        ops.infoGetFn = &qInfo;
        ops.configureFn = &qConf;
        ops.startFn = &qStart;
        ops.txOneFn = &qTx;
        ops.rxOneFn = &qRx;
        ops.allocNetbufFn = &qAlloc;
        ops.netbufDataFn = &qData;
        ops.netbufLengthFn = &qLen;
        ops.netbufSetLengthFn = &qSetLen;
        ops.freeNetbufFn = &qFree;
    }();

    auto pool0 = () @trusted {
        UkAllocOps o;
        o.ctx = cast(void*) 0x1000;
        return UkAllocator.fromOps(o);
    }();
    auto pool1 = () @trusted {
        UkAllocOps o;
        o.ctx = cast(void*) 0x2000;
        return UkAllocator.fromOps(o);
    }();

    import core.stdc.string : memcpy;

    auto shim = () @trusted {
        auto p = cast(NetdevShim*) malloc(NetdevShim.sizeof);
        assert(p !is null);
        static immutable NetdevShim proto;
        memcpy(p, &proto, NetdevShim.sizeof);
        return p;
    }();
    scope (exit)
        () @trusted { free(shim); }();
    shim.setDriver(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert(shim.bindTxQueuePool(0, pool0));
    assert(shim.bindTxQueuePool(1, pool1));
    assert((*shim).init(64, 64, 2, 2));
    assert(shim.start());
    assert(shim.rxQueues() == 2 && shim.txQueues() == 2);

    NetdevQueueT!16 q0;
    NetdevQueueT!16 q1;
    NetdevQueueT!16 qBad;
    assert(shim.bindQueue(0, q0));
    assert(shim.bindQueue(1, q1));
    assert(!shim.bindQueue(2, qBad));
    assert(q0.isBound() && q0.queueId() == 0);
    assert(q1.isBound() && q1.queueId() == 1);
    assert(!qBad.isBound());

    // Push distinct frames into queue 0 and queue 1 RX wires.
    static immutable ubyte[6] frame0 = [0x10, 0x00, 0x00, 0x00, 0x00, 0x01];
    static immutable ubyte[6] frame1 = [0x20, 0x00, 0x00, 0x00, 0x00, 0x02];
    assert(dev.rxWire[0].push(frame0[], 0, 0));
    assert(dev.rxWire[1].push(frame1[], 0, 0));

    // Polling q0 touches only queue 0; polling q1 touches only queue 1.
    assert(q0.pollRx(8) == 1);
    assert(dev.rxPolls[0] >= 1 && dev.rxPolls[1] == 0);
    assert(q1.pollRx(8) == 1);
    assert(dev.rxPolls[1] >= 1);

    ubyte[16] buf;
    size_t len;
    ulong ts;
    assert(q0.recvPacket(buf[], len, ts) && len == 6 && buf[0 .. len] == frame0[]);
    assert(q1.recvPacket(buf[], len, ts) && len == 6 && buf[0 .. len] == frame1[]);

    // Transmitting on q0/q1 hits only its own queue id and bound TX pool.
    assert(q0.stageTxBatched(frame0[]));
    assert(q0.flushAllTx() == 1);
    assert(q1.stageTxBatched(frame1[]));
    assert(q1.flushAllTx() == 1);
    assert(dev.txCalls[0] == 1 && dev.txCalls[1] == 1);
    assert(() @trusted { return dev.lastTxPool[0] == cast(void*) 0x1000; }());
    assert(() @trusted { return dev.lastTxPool[1] == cast(void*) 0x2000; }());
    assert(dev.txWire[0].count() == 1 && dev.txWire[1].count() == 1);
    shim.stop();
}

// Ticket 8544104a75: batch RX pop and direct delivery. The burst mock
// mirrors netkraft_uk_netdev_rx_burst, so the queue runs the batch
// path for pollRx and pollRxDirect.
unittest
{
    import core.stdc.stdlib : free, malloc;
    import core.stdc.string : memcpy;

    struct BBuf
    {
        void* data;
        void* allocPtr;
        ushort len;
    }

    struct BDev
    {
        PacketRing!16 rxWire;
        size_t burstCalls;
        int lastMax; /// last burst count the queue asked for
        int lastCap; /// last slot-array capacity the queue named
        bool started;
    }

    static void* bData(UkNetbuf* p) @system @nogc nothrow
    {
        return (cast(BBuf*) p).data;
    }

    static ushort bLen(UkNetbuf* p) @system @nogc nothrow
    {
        return (cast(BBuf*) p).len;
    }

    static void bSetLen(UkNetbuf* p, ushort l) @system @nogc nothrow
    {
        (cast(BBuf*) p).len = l;
    }

    static void bFree(void* dev, UkNetbuf* p) @system @nogc nothrow
    {
        if (p !is null)
        {
            free((cast(BBuf*) p).allocPtr);
            free(cast(BBuf*) p);
        }
    }

    static UkNetbuf* bAlloc(void* dev, void* allocator, size_t len, ushort head, ushort al) @system @nogc nothrow
    {
        auto b = cast(BBuf*) malloc(BBuf.sizeof);
        void* raw = malloc(len + head);
        b.data = (cast(ubyte*) raw) + head;
        b.allocPtr = raw;
        b.len = 0;
        return cast(UkNetbuf*) b;
    }

    static int bRx(void* dev, ushort qid, UkNetbuf** pkt) @system @nogc nothrow
    {
        auto d = cast(BDev*) dev;
        if (!d.started || qid != 0)
            return 0;
        size_t idx;
        if (d.rxWire.empty() || !d.rxWire.acquireRead(idx))
            return 0;
        const view = d.rxWire.constSlotAt(idx).constSlice();
        UkNetbuf* nb = bAlloc(dev, null, view.length, 0, 0);
        (cast(ubyte*) bData(nb))[0 .. view.length] = view[];
        bSetLen(nb, cast(ushort) view.length);
        d.rxWire.releaseRead();
        *pkt = nb;
        return d.rxWire.empty() ? UK_NETDEV_STATUS_SUCCESS
            : (UK_NETDEV_STATUS_SUCCESS | UK_NETDEV_STATUS_MORE);
    }

    static int bTx(void* dev, ushort qid, UkNetbuf* p) @system @nogc nothrow
    {
        bFree(dev, p);
        return UK_NETDEV_STATUS_SUCCESS;
    }

    static int bInfo(void* dev, UkNetdevInfo* info) @system @nogc nothrow
    {
        info.maxRxQueues = 1;
        info.maxTxQueues = 1;
        info.maxMtu = 1500;
        return 0;
    }

    static int bConf(void* dev, const(UkNetdevConf)* conf) @system @nogc nothrow
    {
        return 0;
    }

    static int bStart(void* dev) @system @nogc nothrow
    {
        (cast(BDev*) dev).started = true;
        return 0;
    }

    static int bBurst(void* dev, ushort qid, UkRxSlot* slots, int max, int cap,
            UkRxEnd* end) @system @nogc nothrow
    {
        auto d = cast(BDev*) dev;
        d.burstCalls += 1;
        d.lastMax = max;
        d.lastCap = cap;
        end.pkt = null;
        end.rc = 0;
        end.bad = 0;
        end.underrun = 0;
        int n = 0;
        // Mirrors the C shim bound: stop at the smaller request. [Ticket
        // f20b7138d2]
        immutable int limit = max < cap ? max : cap;
        while (n < limit)
        {
            UkNetbuf* pkt = null;
            int rc = bRx(dev, qid, &pkt);
            if (rc < 0 || (rc & UK_NETDEV_STATUS_SUCCESS) == 0 || pkt is null)
            {
                end.pkt = pkt;
                end.rc = rc;
                end.bad = 1;
                return n;
            }
            slots[n].pkt = pkt;
            slots[n].data = bData(pkt);
            slots[n].len = bLen(pkt);
            slots[n].flags = 0;
            n++;
            if ((rc & UK_NETDEV_STATUS_MORE) == 0)
                return n;
        }
        return n;
    }

    struct SinkRec
    {
        ubyte[64] bytes;
        size_t n;
        size_t pauseAt; // 0: never pause
    }

    static bool bSink(void* ctx, const(ubyte)[] frame, ulong tsNs, bool hwCsumValid) @trusted
    {
        auto r = cast(SinkRec*) ctx;
        foreach (i; 0 .. frame.length)
            r.bytes[r.n * frame.length + i] = frame[i];
        r.n += 1;
        return r.pauseAt == 0 || r.n != r.pauseAt;
    }

    BDev dev;
    UkNetdevOps ops;
    () @trusted {
        ops.devHandle = &dev;
        ops.infoGetFn = &bInfo;
        ops.configureFn = &bConf;
        ops.startFn = &bStart;
        ops.rxOneFn = &bRx;
        ops.rxBurstFn = &bBurst;
        ops.txOneFn = &bTx;
        ops.allocNetbufFn = &bAlloc;
        ops.netbufDataFn = &bData;
        ops.netbufLengthFn = &bLen;
        ops.netbufSetLengthFn = &bSetLen;
        ops.freeNetbufFn = &bFree;
    }();

    auto shim = () @trusted {
        auto p = cast(NetdevShim*) malloc(NetdevShim.sizeof);
        assert(p !is null);
        static immutable NetdevShim proto;
        memcpy(p, &proto, NetdevShim.sizeof);
        return p;
    }();
    scope (exit)
        () @trusted { free(shim); }();
    shim.setDriver(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert((*shim).init(16, 16, 1, 1));
    assert(shim.start());
    NetdevQueueT!16 q;
    assert(shim.bindQueue(0, q));

    static immutable ubyte[6] f0 = [1, 2, 3, 4, 5, 6];
    static immutable ubyte[6] f1 = [7, 8, 9, 10, 11, 12];
    static immutable ubyte[6] f2 = [13, 14, 15, 16, 17, 18];

    // Direct delivery keeps arrival order and drains the burst.
    assert(dev.rxWire.push(f0[], 0, 0));
    assert(dev.rxWire.push(f1[], 0, 0));
    assert(dev.rxWire.push(f2[], 0, 0));
    SinkRec rec;
    assert(() @trusted { return q.pollRxDirect(&bSink, &rec, 8); }() == 3);
    assert(rec.n == 3);
    assert(rec.bytes[0 .. 6] == f0[]);
    assert(rec.bytes[6 .. 12] == f1[]);
    assert(rec.bytes[12 .. 18] == f2[]);
    assert(dev.rxWire.count() == 0);
    assert(q.stats().rxInspected == 3);
    assert(q.stats().rxAdmittedByTier[RxTier.normal] == 3);

    // Pause: the sink stops after its second frame; the third frame of
    // the burst stages, and the next ring drain picks it up in order.
    assert(dev.rxWire.push(f0[], 0, 0));
    assert(dev.rxWire.push(f1[], 0, 0));
    assert(dev.rxWire.push(f2[], 0, 0));
    SinkRec paused;
    paused.pauseAt = 2;
    assert(() @trusted { return q.pollRxDirect(&bSink, &paused, 8); }() == 2);
    ubyte[16] buf;
    size_t len;
    ulong ts;
    bool hw;
    assert(q.recvPacketChecked(buf[], len, ts, hw) && len == 6 && buf[0 .. len] == f2[]);
    assert(!q.recvPacketChecked(buf[], len, ts, hw));

    // The batch pollRx path stages into the ring like the old path.
    assert(dev.rxWire.push(f0[], 0, 0));
    assert(dev.rxWire.push(f1[], 0, 0));
    assert(q.pollRx(8) == 2);
    assert(q.recvPacketChecked(buf[], len, ts, hw) && buf[0 .. len] == f0[]);
    assert(q.recvPacketChecked(buf[], len, ts, hw) && buf[0 .. len] == f1[]);

    // An empty wire stops both paths silently, without ioError.
    assert(() @trusted { return q.pollRxDirect(&bSink, &rec, 8); }() == 0 && !q.hasIoError());
    assert(q.pollRx(8) == 0 && !q.hasIoError());
    assert(dev.burstCalls > 0);
    shim.stop();
}

// Ticket d9e9369b56: two threads drive ONE queue handle, the way a
// pump round and a syscall thread do. Before the TX gate, the second
// thread could pop the head slot between the first thread's count
// check and its slot read, and NULL reached the driver assert. The
// mock records every submit pointer: it must never see null, every
// staged buffer must be accounted exactly once, and alloc/free must
// balance at the end.
unittest
{
    import core.stdc.stdlib : free, malloc;
    import core.sys.posix.pthread : pthread_create, pthread_join, pthread_t;
    import ldc.intrinsics : llvm_atomic_rmw_add;

    struct RBuf
    {
        void* data;
        void* allocPtr;
        ushort len;
    }

    struct RDev
    {
        bool started;
        size_t accepted; // under the TX gate: plain update is safe
        size_t nullPkts; // under the TX gate: plain update is safe
        size_t allocs; // atomic: staging builds buffers outside the gate
        size_t frees; // atomic: some frees run outside the gate
    }

    static void bump(size_t* counter) @trusted
    {
        llvm_atomic_rmw_add(cast(shared size_t*) counter, 1UL);
    }

    static int rInfo(void* dev, UkNetdevInfo* info) @system @nogc nothrow
    {
        info.maxRxQueues = 1;
        info.maxTxQueues = 1;
        info.maxMtu = 1500;
        info.ioAlign = 8;
        return 0;
    }

    static int rConf(void* dev, const(UkNetdevConf)* conf) @system @nogc nothrow
    {
        return (conf.nbRxQueues == 1 && conf.nbTxQueues == 1) ? 0 : NetdevStatus.errInvalid;
    }

    static int rStart(void* dev) @system @nogc nothrow
    {
        (cast(RDev*) dev).started = true;
        return 0;
    }

    static UkNetbuf* rAlloc(void* dev, void* pool, size_t len, ushort head, ushort align_) @trusted @nogc nothrow
    {
        auto b = cast(RBuf*) malloc(RBuf.sizeof);
        void* raw = malloc(len + head);
        if (b is null || raw is null)
            return null;
        b.data = (cast(ubyte*) raw) + head;
        b.allocPtr = raw;
        b.len = 0;
        bump(&(cast(RDev*) dev).allocs);
        return cast(UkNetbuf*) b;
    }

    static void* rData(UkNetbuf* p) @system @nogc nothrow
    {
        return (cast(RBuf*) p).data;
    }

    static ushort rLen(UkNetbuf* p) @system @nogc nothrow
    {
        return (cast(RBuf*) p).len;
    }

    static void rSetLen(UkNetbuf* p, ushort len) @system @nogc nothrow
    {
        (cast(RBuf*) p).len = len;
    }

    static void rFree(void* dev, UkNetbuf* p) @trusted @nogc nothrow
    {
        if (p !is null)
        {
            free((cast(RBuf*) p).allocPtr);
            free(cast(RBuf*) p);
            bump(&(cast(RDev*) dev).frees);
        }
    }

    static int rTxOne(void* dev, ushort qid, UkNetbuf* p) @trusted @nogc nothrow
    {
        auto d = cast(RDev*) dev;
        if (p is null)
        {
            d.nullPkts++; // runs under the gate: plain update is safe
            return NetdevStatus.errInvalid;
        }
        d.accepted++;
        rFree(dev, p); // the mock driver owns the accepted buffer
        return UK_NETDEV_STATUS_SUCCESS;
    }

    struct WorkerCtx
    {
        NetdevQueueT!16* q;
        size_t iters;
        size_t staged;
    }

    extern (C) static void* raceWorker(void* arg) @trusted @nogc nothrow
    {
        auto c = cast(WorkerCtx*) arg;
        ubyte[6] frame = [0xAA, 0, 0, 0, 0, 0];
        foreach (i; 0 .. c.iters)
        {
            frame[1] = cast(ubyte) i;
            if (c.q.stageTxBatched(frame[]))
                c.staged++;
            c.q.flushAllTx();
        }
        return null;
    }

    RDev dev;
    UkNetdevOps ops;
    () @trusted {
        ops.devHandle = &dev;
        ops.infoGetFn = &rInfo;
        ops.configureFn = &rConf;
        ops.startFn = &rStart;
        ops.txOneFn = &rTxOne;
        ops.allocNetbufFn = &rAlloc;
        ops.netbufDataFn = &rData;
        ops.netbufLengthFn = &rLen;
        ops.netbufSetLengthFn = &rSetLen;
        ops.freeNetbufFn = &rFree;
    }();

    auto shim = () @trusted {
        auto p = cast(NetdevShim*) malloc(NetdevShim.sizeof);
        assert(p !is null);
        static immutable NetdevShim proto;
        import core.stdc.string : memcpy;

        memcpy(p, &proto, NetdevShim.sizeof);
        return p;
    }();
    scope (exit)
        () @trusted { free(shim); }();
    shim.setDriver(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert((*shim).init(32, 32, 1, 1));
    assert(shim.start());

    NetdevQueueT!16 q;
    assert(shim.bindQueue(0, q));
    assert(q.checkTxInvariants()); // empty window: all slots null

    WorkerCtx[2] ctx;
    pthread_t[2] th;
    () @trusted {
        foreach (i; 0 .. 2)
            ctx[i] = WorkerCtx(&q, 3000, 0);
        foreach (i; 0 .. 2)
            assert(pthread_create(&th[i], null, &raceWorker, &ctx[i]) == 0);
        foreach (i; 0 .. 2)
            assert(pthread_join(th[i], null) == 0);
    }();

    q.flushAllTx(); // drain what the last round left behind
    const size_t stagedOk = ctx[0].staged + ctx[1].staged;
    assert(() @trusted { return dev.nullPkts; }() == 0); // the core of the ticket
    assert(() @trusted { return dev.accepted; }() == stagedOk); // once each, none lost
    assert(() @trusted { return dev.allocs == dev.frees; }()); // buffers balance
    assert(q.checkTxInvariants()); // ring is consistent after the race
    q.reset();
    shim.stop();
}
