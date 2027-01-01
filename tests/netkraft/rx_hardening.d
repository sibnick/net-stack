// RX hardening suite for ticket 57287a2053.
// Covers the two defects reported against v0.3.0 on real-L2
// virtio-net and real ENA: a driver-marked partial transport
// checksum must be completed in software before any stack verify
// runs, and transient RX drain ends - empty ring, -EAGAIN, the
// underrun bit - must never latch the sticky ioError that stops the
// pump.
module netkraft.rx_hardening;

import core.stdc.stdlib : free, malloc;

import netkraft.net.wire.checksum : internetChecksum, partialChecksumSeed,
    tcpChecksum, transportChecksum, udpChecksum;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPV4_HLEN_MIN, IPPROTO_TCP, IPPROTO_UDP, Ipv4Header,
    TCP_HLEN_MIN, TcpHeader, UDP_HLEN, UdpHeader, writeEthHeader,
    writeIpv4Header, writeTcpHeader, writeUdpHeader;
import netkraft.net.wire.slice : MutPacketSlice;
import netkraft.plat.unikraft.alloc : UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : NetdevQueue, NetdevShim, NetdevStatus,
    UK_NETBUF_F_DATA_VALID, UK_NETBUF_F_PARTIAL_CSUM, UK_NETDEV_STATUS_MORE,
    UK_NETDEV_STATUS_SUCCESS, UK_NETDEV_STATUS_UNDERRUN, UkHwAddr, UkNetbuf,
    UkNetdevConf, UkNetdevInfo, UkNetdevOps, UkRxEnd, UkRxSlot;

@safe @nogc nothrow:

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

private immutable ubyte[4] HOST_IP = [10, 0, 2, 15];
private immutable ubyte[6] HOST_MAC = [0x02, 0x00, 0x00, 0x11, 0x22, 0x33];
private immutable ubyte[4] PEER_IP = [10, 0, 2, 2];
private immutable ubyte[6] PEER_MAC = [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC];
private immutable ubyte[10] UDP_PAYLOAD = [
    'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l'
];

/// One ARP request frame: Ethernet header plus the 28-byte body.
/// The completion path must leave non-IPv4 frames untouched.
private immutable ubyte[42] ARP_FRAME = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc,
    0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x00, 0x06, 0x00, 0x01, 0x52, 0x54,
    0x00, 0xaa, 0xbb, 0xcc, 10, 0, 2, 2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 10, 0,
    2, 15
];

/// Checksum filling for the builders. seed writes only the
/// pseudo-header seed with the length term, like a CHECKSUM_PARTIAL
/// sender; the device never finished it. full writes the completed
/// transport checksum.
private enum CsumMode : ubyte
{
    seed,
    full,
}

/// Layout of the scripted TCP segment: 24-byte header (timestamp-
/// style options), 10 bytes of data, plus 2 wire padding bytes beyond
/// the total length. The data-offset 6 layout makes the seed with the
/// length term differ from the full checksum, so a seed-filled frame
/// never verifies by accident.
private enum size_t TCP_OPTS = 4;
private enum size_t TCP_DATA = 10;
private enum size_t TCP_PAD = 2;
private enum size_t TCP_SEG_LEN = TCP_HLEN_MIN + TCP_OPTS + TCP_DATA;
private enum size_t TCP_FRAME_LEN = ETH_HLEN + IPV4_HLEN_MIN + TCP_SEG_LEN + TCP_PAD;

/// Builds one Ethernet/IPv4/TCP segment. moreFragments sets the MF bit.
private size_t buildTcpFrame(ushort sp, ushort dp, uint seq, uint ack,
        ubyte tcpFlags, CsumMode mode, bool moreFragments, ubyte[] frame)
{
    immutable size_t totalLen = IPV4_HLEN_MIN + TCP_SEG_LEN;
    if (frame.length < TCP_FRAME_LEN)
        return 0;
    frame[0 .. TCP_FRAME_LEN] = 0;

    EthHeader eth;
    eth.dstMac = HOST_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IP);

    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.totalLength(cast(ushort) totalLen);
    ip.flagsFragOffsetBytes = moreFragments ? [0x20, 0x00] : [0x00, 0x00];
    ip.ttl = 64;
    ip.protocol = IPPROTO_TCP;
    ip.srcAddr = PEER_IP;
    ip.dstAddr = HOST_IP;

    TcpHeader th;
    th.srcPort(sp);
    th.dstPort(dp);
    th.seqNum(seq);
    th.ackNum(ack);
    th.setDataOffset(6);
    th.flags = tcpFlags;
    th.window(16384);
    th.checksum(0);

    MutPacketSlice ethCur = MutPacketSlice(frame[0 .. ETH_HLEN]);
    MutPacketSlice ipCur = MutPacketSlice(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    MutPacketSlice tcpCur = MutPacketSlice(
            frame[ETH_HLEN + IPV4_HLEN_MIN .. ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN]);
    if (!writeEthHeader(ethCur, eth) || !writeIpv4Header(ipCur, ip) || !writeTcpHeader(tcpCur, th))
        return 0;

    immutable size_t tcpStart = ETH_HLEN + IPV4_HLEN_MIN;
    // Option bytes: a NOP run filling the 24-byte header.
    frame[tcpStart + TCP_HLEN_MIN .. tcpStart + TCP_HLEN_MIN + TCP_OPTS] = 1;
    // Payload bytes.
    foreach (i; 0 .. TCP_DATA)
        frame[tcpStart + TCP_HLEN_MIN + TCP_OPTS + i] = cast(ubyte)(0x41 + i);

    immutable ushort ipCsum = internetChecksum(frame[ETH_HLEN .. tcpStart]);
    frame[ETH_HLEN + 10] = cast(ubyte)(ipCsum >> 8);
    frame[ETH_HLEN + 11] = cast(ubyte) ipCsum;
    immutable ushort tcpCsum = mode == CsumMode.seed ? partialChecksumSeed(PEER_IP, HOST_IP, 6,
            cast(ushort) TCP_SEG_LEN) : tcpChecksum(PEER_IP, HOST_IP,
            frame[tcpStart .. ETH_HLEN + totalLen]);
    frame[tcpStart + 16] = cast(ubyte)(tcpCsum >> 8);
    frame[tcpStart + 17] = cast(ubyte) tcpCsum;
    return TCP_FRAME_LEN;
}

/// Builds one Ethernet/IPv4/UDP frame carrying UDP_PAYLOAD.
private size_t buildUdpFrame(ushort sp, ushort dp, CsumMode mode, ubyte[] frame)
{
    immutable size_t udpLen = UDP_HLEN + UDP_PAYLOAD.length;
    immutable size_t frameLen = ETH_HLEN + IPV4_HLEN_MIN + udpLen;
    if (frame.length < frameLen)
        return 0;
    frame[0 .. frameLen] = 0;

    EthHeader eth;
    eth.dstMac = HOST_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IP);

    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.totalLength(cast(ushort)(IPV4_HLEN_MIN + udpLen));
    ip.ttl = 64;
    ip.protocol = IPPROTO_UDP;
    ip.srcAddr = PEER_IP;
    ip.dstAddr = HOST_IP;

    UdpHeader uh;
    uh.srcPort(sp);
    uh.dstPort(dp);
    uh.length(cast(ushort) udpLen);
    uh.checksum(0);

    MutPacketSlice ethCur = MutPacketSlice(frame[0 .. ETH_HLEN]);
    MutPacketSlice ipCur = MutPacketSlice(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    MutPacketSlice udpCur = MutPacketSlice(frame[ETH_HLEN + IPV4_HLEN_MIN .. frameLen]);
    if (!writeEthHeader(ethCur, eth) || !writeIpv4Header(ipCur, ip) || !writeUdpHeader(udpCur, uh))
        return 0;

    immutable size_t udpStart = ETH_HLEN + IPV4_HLEN_MIN;
    frame[udpStart + UDP_HLEN .. frameLen] = UDP_PAYLOAD[];
    immutable ushort ipCsum = internetChecksum(frame[ETH_HLEN .. udpStart]);
    frame[ETH_HLEN + 10] = cast(ubyte)(ipCsum >> 8);
    frame[ETH_HLEN + 11] = cast(ubyte) ipCsum;
    immutable ushort csum = mode == CsumMode.seed ? partialChecksumSeed(PEER_IP, HOST_IP, 17,
            cast(ushort) udpLen) : udpChecksum(PEER_IP, HOST_IP, frame[udpStart .. frameLen]);
    frame[udpStart + 6] = cast(ubyte)(csum >> 8);
    frame[udpStart + 7] = cast(ubyte) csum;
    return frameLen;
}

/// Recomputes the IPv4 transport checksum over the TCP view of one
/// popped frame, honoring the real data offset and total length. Zero
/// sum means the segment verifies.
private bool tcpViewValid(const(ubyte)[] frame)
{
    if (frame.length < ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN)
        return false;
    if (frame[12] != 0x08 || frame[13] != 0x00)
        return false;
    // IHL sits at byte 14, total length at bytes 16-17, fixed in the
    // Ethernet frame: the IP header always starts at byte 14.
    immutable size_t ihlBytes = cast(size_t)(frame[14] & 0x0F) * 4;
    immutable ushort totalLen = cast(ushort)((cast(ushort) frame[16] << 8) | frame[17]);
    if (totalLen < ihlBytes || ETH_HLEN + totalLen > frame.length)
        return false;
    immutable size_t l4 = ETH_HLEN + ihlBytes;
    if (l4 + TCP_HLEN_MIN > ETH_HLEN + totalLen)
        return false;
    ubyte[4] src;
    src[] = frame[ETH_HLEN + 12 .. ETH_HLEN + 16];
    ubyte[4] dst;
    dst[] = frame[ETH_HLEN + 16 .. ETH_HLEN + 20];
    return transportChecksum(src, dst, 6, frame[l4 .. ETH_HLEN + totalLen]) == 0;
}

// ---------------------------------------------------------------------------
// Mock device: scripted RX frames with netbuf flags, scripted stop
// statuses, and a batch-pop variant for the rxBurstFn path.
// ---------------------------------------------------------------------------

private struct MockBuf
{
    void* data;
    void* allocBase;
    ushort len;
    ubyte flags;
}

private struct MockRxItem
{
    ubyte[512] bytes;
    ushort len;
    ubyte flags;
    int status; /// raw status to report for this item
    bool forced; /// report status even when it is not the default
    bool noBuf; /// stop here without delivering a buffer
}

private struct MockRxDev
{
    UkHwAddr mac;
    bool started;
    MockRxItem[16] rxQueue;
    size_t rxHead;
    size_t rxQueued;
    int failRc; /// status to report before the script
    size_t failLeft; /// how many pops report failRc
    int burstEndRc; /// status of the stopping burst call
    int burstEndBad; /// 1 when the burst stopped on a failed pop
    int burstEndUnderrun; /// 1 when the burst drained short

    void queueRx(const(ubyte)[] frame, ubyte flags) @trusted @nogc nothrow
    {
        queueRxItem(frame, flags, 0, false, false);
    }

    void queueRxStatus(const(ubyte)[] frame, ubyte flags, int status) @trusted @nogc nothrow
    {
        queueRxItem(frame, flags, status, true, false);
    }

    void queueRxStop(int status) @trusted @nogc nothrow
    {
        queueRxItem(null, 0, status, true, true);
    }

    private void queueRxItem(const(ubyte)[] frame, ubyte flags, int status, bool forced, bool noBuf) @trusted @nogc nothrow
    {
        if (rxQueued - rxHead >= rxQueue.length)
            return;
        auto item = &rxQueue[rxQueued % rxQueue.length];
        item.len = cast(ushort) frame.length;
        item.flags = flags;
        item.status = status;
        item.forced = forced;
        item.noBuf = noBuf;
        if (frame !is null && frame.length > 0)
            item.bytes[0 .. frame.length] = frame[];
        rxQueued++;
    }
}

static int mInfoGet(void* dev, UkNetdevInfo* info) @system @nogc nothrow
{
    cast(void) dev;
    info.maxRxQueues = 1;
    info.maxTxQueues = 1;
    info.maxMtu = 1500;
    info.ioAlign = 8;
    info.features = 0;
    return 0;
}

static int mConfigure(void* dev, const(UkNetdevConf)* conf) @system @nogc nothrow
{
    cast(void) dev;
    cast(void) conf;
    return 0;
}

static int mQueueConf(void* dev, ushort qid, ushort nbDesc, void* allocator) @system @nogc nothrow
{
    cast(void) dev;
    cast(void) qid;
    cast(void) nbDesc;
    cast(void) allocator;
    return 0;
}

static int mStart(void* dev) @system @nogc nothrow
{
    (cast(MockRxDev*) dev).started = true;
    return 0;
}

static int mHwaddrGet(void* dev, UkHwAddr* address) @system @nogc nothrow
{
    *address = (cast(MockRxDev*) dev).mac;
    return 1;
}

static ushort mMtuGet(void* dev) @system @nogc nothrow
{
    cast(void) dev;
    return 1500;
}

static UkNetbuf* mAllocNetbuf(void* dev, void* allocator, size_t len,
        ushort headroom, ushort alignment) @system @nogc nothrow
{
    cast(void) dev;
    cast(void) allocator;
    cast(void) alignment;
    auto nb = cast(MockBuf*) malloc(MockBuf.sizeof);
    if (nb is null)
        return null;
    void* raw = malloc(len + headroom + 1);
    if (raw is null)
    {
        free(nb);
        return null;
    }
    nb.data = (cast(ubyte*) raw) + headroom;
    nb.allocBase = raw;
    nb.len = 0;
    nb.flags = 0;
    return cast(UkNetbuf*) nb;
}

static void* mNetbufData(UkNetbuf* pkt) @system @nogc nothrow
{
    return (cast(MockBuf*) pkt).data;
}

static ushort mNetbufLength(UkNetbuf* pkt) @system @nogc nothrow
{
    return (cast(MockBuf*) pkt).len;
}

static void mSetNetbufLength(UkNetbuf* pkt, ushort len) @system @nogc nothrow
{
    (cast(MockBuf*) pkt).len = len;
}

static ubyte mNetbufFlags(UkNetbuf* pkt) @system @nogc nothrow
{
    return (cast(MockBuf*) pkt).flags;
}

static void mFreeNetbuf(void* dev, UkNetbuf* pkt) @system @nogc nothrow
{
    cast(void) dev;
    if (pkt !is null)
    {
        free((cast(MockBuf*) pkt).allocBase);
        free(cast(MockBuf*) pkt);
    }
}

static int mRxOne(void* dev, ushort qid, UkNetbuf** pkt) @system @nogc nothrow
{
    cast(void) qid;
    auto m = cast(MockRxDev*) dev;
    if (!m.started)
        return 0;
    if (m.failLeft > 0)
    {
        m.failLeft--;
        return m.failRc;
    }
    if (m.rxQueued == m.rxHead)
        return 0;
    auto item = &m.rxQueue[m.rxHead % m.rxQueue.length];
    m.rxHead++;
    if (item.noBuf)
        return item.status;
    UkNetbuf* nb = mAllocNetbuf(dev, null, item.len, 0, 0);
    if (nb is null)
        return cast(int) NetdevStatus.errNomem;
    (cast(ubyte*) mNetbufData(nb))[0 .. item.len] = item.bytes[0 .. item.len];
    mSetNetbufLength(nb, item.len);
    (cast(MockBuf*) nb).flags = item.flags;
    *pkt = nb;
    if (item.forced)
        return item.status;
    immutable bool more = m.rxQueued > m.rxHead;
    return more ? UK_NETDEV_STATUS_SUCCESS | UK_NETDEV_STATUS_MORE : UK_NETDEV_STATUS_SUCCESS;
}

static int mRxBurst(void* dev, ushort qid, UkRxSlot* slots, int max, int cap, UkRxEnd* end) @system @nogc nothrow
{
    cast(void) qid;
    auto m = cast(MockRxDev*) dev;
    end.pkt = null;
    end.rc = m.burstEndRc;
    end.bad = m.burstEndBad;
    end.underrun = m.burstEndUnderrun;
    if (!m.started)
        return 0;
    // Mirrors the C shim bound: stop at the smaller request. [Ticket
    // f20b7138d2]
    immutable int limit = max < cap ? max : cap;
    size_t got = 0;
    while (cast(int) got < limit && m.rxQueued > m.rxHead)
    {
        auto item = &m.rxQueue[m.rxHead % m.rxQueue.length];
        m.rxHead++;
        if (item.noBuf)
        {
            end.rc = item.status;
            end.bad = 1;
            break;
        }
        UkNetbuf* nb = mAllocNetbuf(dev, null, item.len, 0, 0);
        if (nb is null)
        {
            end.bad = 1;
            end.rc = cast(int) NetdevStatus.errNomem;
            break;
        }
        (cast(ubyte*) mNetbufData(nb))[0 .. item.len] = item.bytes[0 .. item.len];
        mSetNetbufLength(nb, item.len);
        (cast(MockBuf*) nb).flags = item.flags;
        slots[got] = UkRxSlot(nb, mNetbufData(nb), item.len, item.flags);
        got++;
    }
    return cast(int) got;
}

private UkNetdevOps mockOps(ref MockRxDev dev) @trusted
{
    UkNetdevOps ops;
    ops.devHandle = &dev;
    ops.infoGetFn = &mInfoGet;
    ops.configureFn = &mConfigure;
    ops.rxqConfigureFn = &mQueueConf;
    ops.txqConfigureFn = &mQueueConf;
    ops.startFn = &mStart;
    ops.hwaddrGetFn = &mHwaddrGet;
    ops.mtuGetFn = &mMtuGet;
    ops.rxOneFn = &mRxOne;
    ops.allocNetbufFn = &mAllocNetbuf;
    ops.netbufDataFn = &mNetbufData;
    ops.netbufLengthFn = &mNetbufLength;
    ops.netbufSetLengthFn = &mSetNetbufLength;
    ops.netbufFlagsFn = &mNetbufFlags;
    ops.freeNetbufFn = &mFreeNetbuf;
    return ops;
}

/// Brings one shim up on the scripted device and starts it.
private NetdevShim bringUpShim(ref MockRxDev dev) @trusted
{
    dev.mac.addrBytes = HOST_MAC;
    auto shim = NetdevShim.create(mockOps(dev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());
    return shim;
}

// ---------------------------------------------------------------------------
// Ticket 57287a2053: partial RX checksum completion
// ---------------------------------------------------------------------------

@("RX partial TCP seed is completed in software and reported validated")
unittest
{
    MockRxDev dev;
    auto shim = bringUpShim(dev);

    ubyte[96] frame;
    immutable size_t frameLen = buildTcpFrame(51000, 80, 7, 0, 0x02,
            CsumMode.seed, false, frame[]);
    assert(frameLen == TCP_FRAME_LEN);
    // The seed alone does not verify: the software path would drop it.
    assert(!tcpViewValid(frame[0 .. frameLen]));

    dev.queueRx(frame[0 .. frameLen], UK_NETBUF_F_PARTIAL_CSUM);
    assert(shim.pollRx() == 1);
    assert(!shim.hasIoError());

    ubyte[256] dst;
    size_t len;
    ulong ts;
    bool hwValid;
    assert(shim.recvPacketChecked(dst[], len, ts, hwValid));
    assert(hwValid); // the completed frame reports hardware-valid
    assert(tcpViewValid(dst[0 .. len])); // and now verifies

    // A plain frame behind it keeps its own metadata: no DATA_VALID leak.
    immutable size_t plainLen = buildTcpFrame(51001, 80, 8, 0, 0x10,
            CsumMode.full, false, frame[]);
    assert(plainLen == TCP_FRAME_LEN);
    assert(tcpViewValid(frame[0 .. plainLen]));
    dev.queueRx(frame[0 .. plainLen], 0);
    assert(shim.pollRx() == 1);
    assert(shim.recvPacketChecked(dst[], len, ts, hwValid));
    assert(!hwValid);
    assert(tcpViewValid(dst[0 .. len]));
}

@("RX partial checksum survives the unchecked pop path too")
unittest
{
    MockRxDev dev;
    auto shim = bringUpShim(dev);

    ubyte[96] frame;
    immutable size_t frameLen = buildTcpFrame(51002, 80, 9, 0, 0x02,
            CsumMode.seed, false, frame[]);
    assert(frameLen > 0);
    dev.queueRx(frame[0 .. frameLen], UK_NETBUF_F_PARTIAL_CSUM);
    assert(shim.pollRx() == 1);

    // recvPacket does not report offload; the completed bytes still
    // pass the socket-layer software verify.
    ubyte[256] dst;
    size_t len;
    ulong ts;
    assert(shim.recvPacket(dst[], len, ts));
    assert(tcpViewValid(dst[0 .. len]));
}

@("RX partial UDP seed is completed with the RFC 768 non-zero rule")
unittest
{
    MockRxDev dev;
    auto shim = bringUpShim(dev);

    ubyte[64] frame;
    immutable size_t frameLen = buildUdpFrame(53, 5353, CsumMode.seed, frame[]);
    assert(frameLen > 0);
    dev.queueRx(frame[0 .. frameLen], UK_NETBUF_F_PARTIAL_CSUM);
    assert(shim.pollRx() == 1);

    ubyte[256] dst;
    size_t len;
    ulong ts;
    bool hwValid;
    assert(shim.recvPacketChecked(dst[], len, ts, hwValid));
    assert(hwValid);
    immutable size_t udpStart = ETH_HLEN + IPV4_HLEN_MIN;
    ubyte[4] src;
    src[] = dst[ETH_HLEN + 12 .. ETH_HLEN + 16];
    ubyte[4] dstIp;
    dstIp[] = dst[ETH_HLEN + 16 .. ETH_HLEN + 20];
    const(ubyte)[] segment = dst[udpStart .. len];
    assert(transportChecksum(src, dstIp, 17, segment) == 0);
    assert(udpChecksum(src, dstIp, segment) != 0); // RFC 768: never zero on the wire
}

@("RX completion leaves non-IPv4 and fragmented frames untouched")
unittest
{
    MockRxDev dev;
    auto shim = bringUpShim(dev);

    // ARP: the partial mark is dropped, the bytes stay as delivered.
    dev.queueRx(ARP_FRAME[], UK_NETBUF_F_PARTIAL_CSUM);

    // Fragmented UDP (MF set): completion is skipped, verify stays on.
    ubyte[64] fragFrame;
    immutable size_t fragLen = buildUdpFrame(53, 5354, CsumMode.seed, fragFrame[]);
    assert(fragLen > 0);
    fragFrame[ETH_HLEN + 6] |= 0x20; // MF
    immutable ushort ipCsum = internetChecksum(fragFrame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    fragFrame[ETH_HLEN + 10] = cast(ubyte)(ipCsum >> 8);
    fragFrame[ETH_HLEN + 11] = cast(ubyte) ipCsum;
    ubyte[64] fragCopy;
    fragCopy[0 .. fragLen] = fragFrame[0 .. fragLen];
    dev.queueRx(fragFrame[0 .. fragLen], UK_NETBUF_F_PARTIAL_CSUM);

    assert(shim.pollRx() == 2);
    assert(!shim.hasIoError());

    ubyte[256] dst;
    size_t len;
    ulong ts;
    bool hwValid;
    assert(shim.recvPacketChecked(dst[], len, ts, hwValid));
    assert(!hwValid);
    assert(dst[0 .. len] == ARP_FRAME[]);

    assert(shim.recvPacketChecked(dst[], len, ts, hwValid));
    assert(!hwValid);
    assert(dst[0 .. len] == fragCopy[0 .. fragLen]);
}

// ---------------------------------------------------------------------------
// Ticket 57287a2053: transient RX statuses must not latch ioError
// ---------------------------------------------------------------------------

@("RX underrun ends the drain without ioError and the pump keeps serving")
unittest
{
    MockRxDev dev;
    auto shim = bringUpShim(dev);

    // An empty ring reported as underrun (the ENA keep-alive case).
    dev.failRc = cast(int) UK_NETDEV_STATUS_UNDERRUN;
    dev.failLeft = 1;
    assert(shim.pollRx() == 0);
    assert(!shim.hasIoError());

    // A delivered frame whose status carries the underrun bit is
    // accepted; the drain ends; the next poll serves the rest.
    ubyte[96] frame;
    immutable size_t frameLen = buildTcpFrame(51003, 80, 10, 0, 0x10,
            CsumMode.full, false, frame[]);
    assert(frameLen > 0);
    dev.queueRxStatus(frame[0 .. frameLen], UK_NETBUF_F_DATA_VALID,
            UK_NETDEV_STATUS_SUCCESS | UK_NETDEV_STATUS_UNDERRUN);
    dev.queueRx(frame[0 .. frameLen], UK_NETBUF_F_DATA_VALID);
    assert(shim.pollRx() == 1);
    assert(!shim.hasIoError());
    assert(shim.rxPending() == 1);
    assert(shim.pollRx() == 1);
    assert(shim.rxPending() == 2);
    assert(!shim.hasIoError());
}

@("RX -EAGAIN ends the drain without ioError")
unittest
{
    MockRxDev dev;
    auto shim = bringUpShim(dev);

    dev.failRc = cast(int) NetdevStatus.errAgain;
    dev.failLeft = 1;
    assert(shim.pollRx() == 0);
    assert(!shim.hasIoError());

    ubyte[96] frame;
    immutable size_t frameLen = buildTcpFrame(51004, 80, 11, 0, 0x10,
            CsumMode.full, false, frame[]);
    assert(frameLen > 0);
    dev.queueRx(frame[0 .. frameLen], 0);
    assert(shim.pollRx() == 1);
    assert(shim.rxPending() == 1);
    assert(!shim.hasIoError());
}

@("RX hard status latches ioError once on the shim and the queue")
unittest
{
    MockRxDev dev;
    auto shim = bringUpShim(dev);

    dev.failRc = cast(int) NetdevStatus.errIo;
    dev.failLeft = 1;
    assert(shim.pollRx() == 0);
    assert(shim.hasIoError());

    // The same rule holds on a queue handle popping with rxOneFn.
    MockRxDev qdev;
    auto qshim = bringUpShim(qdev);
    NetdevQueue queue;
    assert(qshim.bindQueue(0, queue));
    qdev.failRc = cast(int) NetdevStatus.errNomem;
    qdev.failLeft = 1;
    assert(queue.pollRx() == 0);
    assert(queue.hasIoError());
    assert(!qshim.hasIoError()); // the shim itself never saw the status
}

@("RX SUCCESS without a buffer latches ioError")
unittest
{
    MockRxDev dev;
    auto shim = bringUpShim(dev);

    dev.queueRxStop(UK_NETDEV_STATUS_SUCCESS);
    assert(shim.pollRx() == 0);
    assert(shim.hasIoError());
}

// ---------------------------------------------------------------------------
// Ticket 57287a2053: queue paths (staged, direct, burst)
// ---------------------------------------------------------------------------

@("Queue staged path completes partial checksums for recvPacketChecked")
unittest
{
    MockRxDev dev;
    auto shim = bringUpShim(dev);
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));

    ubyte[96] frame;
    immutable size_t frameLen = buildTcpFrame(51005, 80, 12, 0, 0x02,
            CsumMode.seed, false, frame[]);
    assert(frameLen > 0);
    dev.queueRx(frame[0 .. frameLen], UK_NETBUF_F_PARTIAL_CSUM);
    assert(queue.pollRx() == 1);
    assert(!queue.hasIoError());

    ubyte[256] dst;
    size_t len;
    ulong ts;
    bool hwValid;
    assert(queue.recvPacketChecked(dst[], len, ts, hwValid));
    assert(hwValid);
    assert(tcpViewValid(dst[0 .. len]));
}

private struct SinkCtx
{
    size_t calls;
    bool lastValid;
    bool csumZero;
}

static bool sinkFn(void* ctx, const(ubyte)[] frame, ulong tsNs, bool hwCsumValid) @trusted @nogc nothrow
{
    cast(void) tsNs;
    auto c = cast(SinkCtx*) ctx;
    c.calls++;
    c.lastValid = hwCsumValid;
    c.csumZero = tcpViewValid(frame);
    return true;
}

@("pollRxDirect reports a completed partial checksum as hardware-valid")
unittest
{
    MockRxDev dev;
    auto shim = bringUpShim(dev);
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));

    ubyte[96] frame;
    immutable size_t frameLen = buildTcpFrame(51006, 80, 13, 0, 0x02,
            CsumMode.seed, false, frame[]);
    assert(frameLen > 0);
    dev.queueRx(frame[0 .. frameLen], UK_NETBUF_F_PARTIAL_CSUM);

    SinkCtx ctx;
    () @trusted {
        immutable size_t got = queue.pollRxDirect(&sinkFn, &ctx, 8);
        assert(got == 1);
    }();
    assert(ctx.calls == 1);
    assert(ctx.lastValid); // DATA_VALID rode the driver buffer into the sink
    assert(ctx.csumZero);
    assert(!queue.hasIoError());
}

@("Burst RX: underrun report keeps frames and sets no error")
unittest
{
    MockRxDev dev;
    dev.mac.addrBytes = HOST_MAC;
    UkNetdevOps ops = mockOps(dev);
    () @trusted { ops.rxBurstFn = &mRxBurst; }();
    auto shim = NetdevShim.create(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));

    ubyte[96] frame;
    immutable size_t frameLen = buildTcpFrame(51007, 80, 14, 0, 0x10,
            CsumMode.seed, false, frame[]);
    assert(frameLen > 0);
    dev.queueRx(frame[0 .. frameLen], UK_NETBUF_F_PARTIAL_CSUM);
    dev.queueRx(frame[0 .. frameLen], UK_NETBUF_F_PARTIAL_CSUM);
    dev.burstEndUnderrun = 1; // the driver could not refill after the burst
    assert(queue.pollRx() == 2);
    assert(!queue.hasIoError());

    ubyte[256] dst;
    size_t len;
    ulong ts;
    bool hwValid;
    assert(queue.recvPacketChecked(dst[], len, ts, hwValid));
    assert(hwValid);
    assert(tcpViewValid(dst[0 .. len]));
    assert(queue.recvPacketChecked(dst[], len, ts, hwValid));
    assert(hwValid);
    assert(tcpViewValid(dst[0 .. len]));
}

@("Burst RX: hard tail status latches ioError, transient tail does not")
unittest
{
    MockRxDev dev;
    dev.mac.addrBytes = HOST_MAC;
    UkNetdevOps ops = mockOps(dev);
    () @trusted { ops.rxBurstFn = &mRxBurst; }();
    auto shim = NetdevShim.create(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));

    ubyte[96] frame;
    immutable size_t frameLen = buildTcpFrame(51008, 80, 15, 0, 0x10,
            CsumMode.full, false, frame[]);
    assert(frameLen > 0);

    // Transient stop: an -EAGAIN tail status stays healthy.
    dev.queueRx(frame[0 .. frameLen], 0);
    dev.queueRxStop(cast(int) NetdevStatus.errAgain);
    assert(queue.pollRx() == 1);
    assert(!queue.hasIoError());

    // Hard stop: a bad tail status with -EIO latches.
    dev.queueRx(frame[0 .. frameLen], 0);
    dev.queueRxStop(cast(int) NetdevStatus.errIo);
    assert(queue.pollRx() == 1);
    assert(queue.hasIoError());
}

@("completeRxPartialCsum rejects truncated IPv4 UDP inside padded Ethernet frame")
unittest
{
    // Ticket 61827a7637: 60-byte padded Ethernet frame whose IPv4 totalLen
    // is 24 (20-byte IPv4 header + only 4 bytes of UDP). Must not touch
    // bytes past l4End or set UK_NETBUF_F_DATA_VALID.
    MockRxDev dev;
    dev.mac.addrBytes = HOST_MAC;
    UkNetdevOps ops = mockOps(dev);
    auto shim = NetdevShim.create(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));

    ubyte[60] frame;
    frame[] = 0xAA;
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[14] = 0x45; // IPv4, IHL=5 (20 bytes)
    frame[16] = 0x00;
    frame[17] = 24;   // totalLen = 24 -> l4End = 38 < l4 + UDP_HLEN (42)
    frame[20] = 0x00;
    frame[21] = 0x00; // non-fragment
    frame[23] = 17;   // IPPROTO_UDP

    dev.queueRx(frame[], UK_NETBUF_F_PARTIAL_CSUM);
    assert(queue.pollRx() == 1);
    assert(!queue.hasIoError());

    ubyte[256] dst;
    size_t len;
    ulong ts;
    bool hwValid;
    assert(queue.recvPacketChecked(dst[], len, ts, hwValid));
    assert(len == 60);
    assert(!hwValid);
    // Bytes at l4 + 6 .. l4 + 8 (offsets 40..42) must stay untouched.
    assert(dst[40] == 0xAA && dst[41] == 0xAA);
}

@("Burst RX: positive non-transient tail status without pkt latches ioError")
unittest
{
    // Ticket 61827a7637: parity with rxOneFn when rc == UK_NETDEV_STATUS_MORE
    // and pkt is null.
    MockRxDev dev;
    dev.mac.addrBytes = HOST_MAC;
    UkNetdevOps ops = mockOps(dev);
    () @trusted { ops.rxBurstFn = &mRxBurst; }();
    auto shim = NetdevShim.create(ops, UkAllocator.createDefault(), PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));

    ubyte[96] frame;
    immutable size_t frameLen = buildTcpFrame(51009, 80, 16, 0, 0x10,
            CsumMode.full, false, frame[]);
    assert(frameLen > 0);
    dev.queueRx(frame[0 .. frameLen], 0);
    dev.queueRxStop(UK_NETDEV_STATUS_MORE);
    assert(queue.pollRx() == 1);
    assert(queue.hasIoError());
}
