// Hardware TX/RX checksum offload suite for ticket f68a61f8b4.
// Covers DATA_VALID propagation through the netdev ABI shim, RX
// verify-skip behavior, TX metadata population with the negotiated
// device, and the software fallback when the feature is absent.
module netkraft.csum_offload;

import core.stdc.stdlib : free, malloc;

import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4DispatchResult, Ipv4RxEvent, Ipv4Stack;
import netkraft.net.udp.endpoint : UdpEndpoint, UdpPacket, UdpRxAction;
import netkraft.net.tcp.endpoint : TcpEndpoint;
import netkraft.net.wire.checksum : checksumAdd, checksumFold, internetChecksum,
    partialChecksumSeed, tcpChecksum, transportChecksum, udpChecksum, verifyChecksum;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPPROTO_TCP, IPPROTO_UDP, IPV4_HLEN_MIN, Ipv4Header,
    parseEthHeader, parseIpv4Header, parseTcpHeader, TcpHeader, UdpHeader,
    writeEthHeader, writeIpv4Header, writeTcpHeader, writeUdpHeader;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;
import netkraft.plat.unikraft.alloc : UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : NetdevShim, NetdevQueue, UK_NETBUF_F_DATA_VALID,
    UK_NETBUF_F_GSO_TCPV4, UK_NETBUF_F_PARTIAL_CSUM, UK_NETDEV_F_TSO4,
    UK_NETDEV_F_PARTIAL_CSUM, UK_NETDEV_STATUS_MORE,
    UK_NETDEV_STATUS_SUCCESS, UkHwAddr, UkNetbuf, UkNetdevConf, UkNetdevInfo, UkNetdevOps;
import netkraft.posix.socket : SocketError, SocketTable, SocketType;

@safe @nogc nothrow:

// ---------------------------------------------------------------------------
// Mock device with offload metadata capture
// ---------------------------------------------------------------------------

private struct MockBuf
{
    void* data;
    void* allocBase;
    ushort len;
    ubyte flags;
    ushort csumStart;
    ushort csumOffset;
    ushort headerLen; // GSO header span (ticket 81e97e63fb)
    ushort gsoSize; // GSO segment payload size
}

private struct MockRxItem
{
    ubyte[512] bytes;
    ushort len;
    ubyte flags;
}

private struct MockTxItem
{
    ubyte[3072] bytes; // sized for one GSO frame (ticket 81e97e63fb)
    ushort len;
    ubyte flags;
    ushort csumStart;
    ushort csumOffset;
    ushort headerLen;
    ushort gsoSize;
}

/// Loopback device that feeds scripted RX frames with netbuf flags and
/// records the metadata of every submitted TX netbuf.
private struct CsumMockDev
{
    UkHwAddr mac;
    uint features;
    bool started;
    MockRxItem[16] rxQueue;
    size_t rxHead;
    size_t rxQueued;
    MockTxItem[16] txLog;
    size_t txLogged;

    void queueRx(const(ubyte)[] frame, ubyte flags) @trusted @nogc nothrow
    {
        if (rxQueued - rxHead >= rxQueue.length)
            return;
        auto item = &rxQueue[rxQueued % rxQueue.length];
        item.len = cast(ushort) frame.length;
        item.flags = flags;
        item.bytes[0 .. frame.length] = frame[];
        rxQueued++;
    }
}

static int mInfoGet(void* dev, UkNetdevInfo* info) @system @nogc nothrow
{
    auto m = cast(CsumMockDev*) dev;
    info.maxRxQueues = 1;
    info.maxTxQueues = 1;
    info.maxMtu = 1500;
    info.ioAlign = 8;
    info.features = m.features;
    return 0;
}

static int mConfigure(void* dev, const(UkNetdevConf)* conf) @system @nogc nothrow
{
    cast(void) conf;
    cast(void) dev;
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
    (cast(CsumMockDev*) dev).started = true;
    return 0;
}

static int mHwaddrGet(void* dev, UkHwAddr* address) @system @nogc nothrow
{
    *address = (cast(CsumMockDev*) dev).mac;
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
    nb.csumStart = 0;
    nb.csumOffset = 0;
    nb.headerLen = 0;
    nb.gsoSize = 0;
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

static void mSetPartialCsum(UkNetbuf* pkt, ushort csumStart, ushort csumOffset) @system @nogc nothrow
{
    auto nb = cast(MockBuf*) pkt;
    nb.flags |= UK_NETBUF_F_PARTIAL_CSUM;
    nb.csumStart = csumStart;
    nb.csumOffset = csumOffset;
}

static void mSetGso(UkNetbuf* pkt, ushort headerLen, ushort gsoSize) @system @nogc nothrow
{
    auto nb = cast(MockBuf*) pkt;
    nb.flags |= UK_NETBUF_F_GSO_TCPV4;
    nb.headerLen = headerLen;
    nb.gsoSize = gsoSize;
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
    auto m = cast(CsumMockDev*) dev;
    if (!m.started || m.rxQueued == m.rxHead)
        return 0;
    auto item = &m.rxQueue[m.rxHead % m.rxQueue.length];
    UkNetbuf* nb = mAllocNetbuf(dev, null, item.len, 0, 0);
    if (nb is null)
        return -12;
    (cast(ubyte*) mNetbufData(nb))[0 .. item.len] = item.bytes[0 .. item.len];
    mSetNetbufLength(nb, item.len);
    (cast(MockBuf*) nb).flags = item.flags;
    m.rxHead++;
    *pkt = nb;
    // Report MORE while the script still has frames queued, so one
    // poll drains the whole batch like a real burst-capable device.
    immutable bool more = m.rxQueued > m.rxHead;
    return more ? UK_NETDEV_STATUS_SUCCESS | UK_NETDEV_STATUS_MORE : UK_NETDEV_STATUS_SUCCESS;
}

static int mTxOne(void* dev, ushort qid, UkNetbuf* pkt) @system @nogc nothrow
{
    cast(void) qid;
    auto m = cast(CsumMockDev*) dev;
    if (!m.started || pkt is null || m.txLogged >= m.txLog.length)
        return -22;
    auto nb = cast(MockBuf*) pkt;
    auto log = &m.txLog[m.txLogged];
    log.len = nb.len;
    log.flags = nb.flags;
    log.csumStart = nb.csumStart;
    log.csumOffset = nb.csumOffset;
    log.headerLen = nb.headerLen;
    log.gsoSize = nb.gsoSize;
    log.bytes[0 .. nb.len] = (cast(ubyte*) nb.data)[0 .. nb.len];
    m.txLogged++;
    mFreeNetbuf(dev, pkt);
    return UK_NETDEV_STATUS_SUCCESS;
}

private UkNetdevOps mockOps(ref CsumMockDev dev) @trusted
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
    ops.txOneFn = &mTxOne;
    ops.allocNetbufFn = &mAllocNetbuf;
    ops.netbufDataFn = &mNetbufData;
    ops.netbufLengthFn = &mNetbufLength;
    ops.netbufSetLengthFn = &mSetNetbufLength;
    ops.netbufFlagsFn = &mNetbufFlags;
    ops.netbufSetPartialCsumFn = &mSetPartialCsum;
    ops.netbufSetGsoFn = &mSetGso;
    ops.freeNetbufFn = &mFreeNetbuf;
    return ops;
}

// ---------------------------------------------------------------------------
// Frame builders
// ---------------------------------------------------------------------------

private static immutable ubyte[4] HOST_IP = [10, 0, 2, 15];
private static immutable ubyte[6] HOST_MAC = [
    0x02, 0x00, 0x00, 0x11, 0x22, 0x33
];
private static immutable ubyte[4] PEER_IP = [10, 0, 2, 2];
private static immutable ubyte[6] PEER_MAC = [
    0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc
];

/// Builds one Ethernet/IPv4/TCP frame. badChecksums corrupts the IPv4
/// header checksum and the TCP checksum by one bit each.
private size_t buildTcpFrame(ushort sp, ushort dp, uint seq, uint ack,
        ubyte tcpFlags, bool badChecksums, ubyte[] frame, ushort wnd = 16384)
{
    immutable size_t frameLen = ETH_HLEN + IPV4_HLEN_MIN + 20;
    if (frame.length < frameLen)
        return 0;

    EthHeader eth;
    eth.dstMac = HOST_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IP);

    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.totalLength(cast(ushort)(IPV4_HLEN_MIN + 20));
    ip.ttl = 64;
    ip.protocol = IPPROTO_TCP;
    ip.srcAddr = PEER_IP;
    ip.dstAddr = HOST_IP;

    TcpHeader th;
    th.srcPort(sp);
    th.dstPort(dp);
    th.seqNum(seq);
    th.ackNum(ack);
    th.setDataOffset(5);
    th.flags = tcpFlags;
    th.window(wnd);

    MutPacketSlice ethCur = MutPacketSlice(frame[0 .. ETH_HLEN]);
    MutPacketSlice ipCur = MutPacketSlice(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    MutPacketSlice tcpCur = MutPacketSlice(frame[ETH_HLEN + IPV4_HLEN_MIN .. frameLen]);
    if (!writeEthHeader(ethCur, eth) || !writeIpv4Header(ipCur, ip) || !writeTcpHeader(tcpCur, th))
        return 0;

    immutable size_t tcpStart = ETH_HLEN + IPV4_HLEN_MIN;
    ushort ipCsum = internetChecksum(frame[ETH_HLEN .. tcpStart]);
    frame[ETH_HLEN + 10] = cast(ubyte)(ipCsum >> 8);
    frame[ETH_HLEN + 11] = cast(ubyte)(ipCsum & 0xFF);
    ushort tcpCsum = tcpChecksum(PEER_IP, HOST_IP, frame[tcpStart .. frameLen]);
    frame[tcpStart + 16] = cast(ubyte)(tcpCsum >> 8);
    frame[tcpStart + 17] = cast(ubyte)(tcpCsum & 0xFF);
    if (badChecksums)
    {
        frame[ETH_HLEN + 11] ^= 0x01; // corrupt the IPv4 header checksum
        frame[tcpStart + 17] ^= 0x01; // corrupt the TCP checksum
    }
    return frameLen;
}

/// Builds one Ethernet/IPv4/UDP frame to the host. badChecksum
/// corrupts the UDP checksum by one bit.
private size_t buildUdpFrame(ushort sp, ushort dp, const(ubyte)[] payload,
        bool badChecksum, ubyte[] frame)
{
    immutable size_t udpLen = 8 + payload.length;
    immutable size_t frameLen = ETH_HLEN + IPV4_HLEN_MIN + udpLen;
    if (frame.length < frameLen)
        return 0;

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

    MutPacketSlice ethCur = MutPacketSlice(frame[0 .. ETH_HLEN]);
    MutPacketSlice ipCur = MutPacketSlice(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    MutPacketSlice udpCur = MutPacketSlice(frame[ETH_HLEN + IPV4_HLEN_MIN .. frameLen]);
    if (!writeEthHeader(ethCur, eth) || !writeIpv4Header(ipCur, ip) || !writeUdpHeader(udpCur, uh))
        return 0;

    immutable size_t udpStart = ETH_HLEN + IPV4_HLEN_MIN;
    frame[udpStart + 8 .. frameLen] = payload[];
    ushort ipCsum = internetChecksum(frame[ETH_HLEN .. udpStart]);
    frame[ETH_HLEN + 10] = cast(ubyte)(ipCsum >> 8);
    frame[ETH_HLEN + 11] = cast(ubyte)(ipCsum & 0xFF);
    ushort csum = udpChecksum(PEER_IP, HOST_IP, frame[udpStart .. frameLen]);
    frame[udpStart + 6] = cast(ubyte)(csum >> 8);
    frame[udpStart + 7] = cast(ubyte)(csum & 0xFF);
    if (badChecksum)
        frame[udpStart + 7] ^= 0x01;
    return frameLen;
}

// ---------------------------------------------------------------------------
// Shared stack harness
// ---------------------------------------------------------------------------

/// One stack, endpoint pair, and descriptor table owned by a test.
private struct CsumHarness
{
    Ipv4Stack stack;
    UdpEndpoint udp;
    TcpEndpoint tcp;
    SocketTable table;
}

private void initHarness(ref CsumHarness h, bool txOffload, bool segOffload = false)
{
    // Resolve the peer once so TX builders emit frames directly.
    h.stack.arp.update(PEER_IP, PEER_MAC, 1);
    Ipv4Config cfg;
    cfg.localIp = HOST_IP;
    cfg.netmask = [255, 255, 255, 0];
    cfg.localMac = HOST_MAC;
    cfg.txChecksumOffload = txOffload;
    cfg.txSegmentOffload = segOffload; // ticket 81e97e63fb
    assert(h.stack.init(cfg));
    assert(h.table.link(&h.stack, &h.udp, &h.tcp));
}

@("negotiation: supportsChecksumOffload mirrors the advertised device features")
unittest
{
    CsumMockDev dev;
    dev.mac.addrBytes = HOST_MAC;
    auto shim = NetdevShim.create(mockOps(dev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(!shim.supportsChecksumOffload());

    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));
    assert(!queue.supportsChecksumOffload());

    CsumMockDev offDev;
    offDev.mac.addrBytes = HOST_MAC;
    offDev.features = UK_NETDEV_F_PARTIAL_CSUM;
    auto offShim = NetdevShim.create(mockOps(offDev),
            UkAllocator.createDefault(), PlatformClock.createDefault());
    assert(offShim.init(64, 64, 1, 1));
    assert(offShim.supportsChecksumOffload());
    NetdevQueue offQueue;
    assert(offShim.bindQueue(0, offQueue));
    assert(offQueue.supportsChecksumOffload());
}

@("RX ABI: DATA_VALID propagates from netbuf flags to recvPacketChecked")
unittest
{
    CsumMockDev dev;
    dev.mac.addrBytes = HOST_MAC;
    auto shim = NetdevShim.create(mockOps(dev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());

    ubyte[64] frame;
    immutable size_t frameLen = buildTcpFrame(51000, 80, 1, 0, 0x02, false, frame[]);
    assert(frameLen > 0);
    dev.queueRx(frame[0 .. frameLen], UK_NETBUF_F_DATA_VALID);
    dev.queueRx(frame[0 .. frameLen], 0);

    assert(shim.pollRx() == 2);
    ubyte[256] dst;
    size_t len;
    ulong ts;
    bool hwValid;
    assert(shim.recvPacketChecked(dst[], len, ts, hwValid));
    assert(hwValid);
    assert(shim.recvPacketChecked(dst[], len, ts, hwValid));
    assert(!hwValid);

    // Queue handles carry the same metadata.
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));
    dev.queueRx(frame[0 .. frameLen], UK_NETBUF_F_DATA_VALID);
    assert(queue.pollRx() == 1);
    assert(queue.recvPacketChecked(dst[], len, ts, hwValid));
    assert(hwValid);
}

@("RX skip: hardware-validated frames bypass the IPv4 and TCP verifies")
unittest
{
    static immutable ubyte[4] anyIp = [0, 0, 0, 0];
    CsumHarness h;
    initHarness(h, false);
    int listenFd = h.table.socket(SocketType.stream);
    assert(listenFd >= 0);
    assert(h.table.bind(listenFd, anyIp, 443) == SocketError.ok);
    assert(h.table.listen(listenFd, 4) == SocketError.ok);

    ubyte[64] frame;
    ubyte[2048] txBuf;
    // SYN with both the IPv4 header checksum and the TCP checksum broken.
    immutable size_t frameLen = buildTcpFrame(51000, 443, 1, 0, 0x02, true, frame[]);
    assert(frameLen > 0);

    // Without the flag the software verifies drop the segment.
    assert(h.table.ingest(frame[0 .. frameLen], 10, txBuf[]) == 0);

    // The device flag skips both verifies: the SYN is accepted and a
    // SYN-ACK reply frame comes back.
    immutable size_t replyLen = h.table.ingest(frame[0 .. frameLen], 10, txBuf[], true);
    assert(replyLen > 0);

    // The reply is a well-formed IPv4 TCP segment with a valid header
    // checksum written in software.
    PacketSlice ps = PacketSlice(txBuf[0 .. replyLen]);
    EthHeader eh;
    Ipv4Header ih;
    TcpHeader th;
    assert(parseEthHeader(ps, eh) && parseIpv4Header(ps, ih) && parseTcpHeader(ps, th));
    assert(ih.protocol == IPPROTO_TCP);
    assert(verifyChecksum(txBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));
}

@("RX skip: hardware-validated UDP datagrams bypass the pseudo-header verify")
unittest
{
    Ipv4Config cfg;
    cfg.localIp = HOST_IP;
    cfg.netmask = [255, 255, 255, 0];
    cfg.localMac = HOST_MAC;
    Ipv4Stack stack;
    assert(stack.init(cfg));
    UdpEndpoint ep;
    int idx = ep.bind(7);
    assert(idx >= 0);

    ubyte[64] frame;
    ubyte[2048] txBuf;
    static immutable ubyte[4] body = [0xDE, 0xAD, 0xBE, 0xEF];
    immutable size_t frameLen = buildUdpFrame(40000, 7, body[], true, frame[]);
    assert(frameLen > 0);

    Ipv4DispatchResult dres = stack.receiveFrame(frame[0 .. frameLen], 10, txBuf[]);
    assert(dres.event == Ipv4RxEvent.deliverUdp);
    auto res = ep.receive(stack, frame[0 .. frameLen], dres, 10, txBuf[]);
    assert(res.action == UdpRxAction.badChecksum);

    UdpPacket pkt;
    assert(!ep.pop(idx, pkt));

    dres = stack.receiveFrame(frame[0 .. frameLen], 10, txBuf[], true);
    assert(dres.event == Ipv4RxEvent.deliverUdp);
    assert(dres.hwCsumValid);
    res = ep.receive(stack, frame[0 .. frameLen], dres, 10, txBuf[]);
    assert(res.action == UdpRxAction.delivered);
    assert(ep.pop(idx, pkt));
    assert(pkt.srcIp == PEER_IP && pkt.srcPort == 40000);
    assert(pkt.data[0 .. pkt.length] == body[]);
}

@("TX offload: seeded UDP frames carry the seed, flag, and checksum geometry")
unittest
{
    CsumMockDev dev;
    dev.mac.addrBytes = HOST_MAC;
    dev.features = UK_NETDEV_F_PARTIAL_CSUM;
    auto shim = NetdevShim.create(mockOps(dev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());

    CsumHarness h;
    initHarness(h, shim.supportsChecksumOffload());
    int fd = h.table.socket(SocketType.dgram);
    assert(fd >= 0);
    assert(h.table.bind(fd, HOST_IP, 53) == SocketError.ok);

    static immutable ubyte[3] payload = [1, 2, 3];
    ubyte[2048] txBuf;
    size_t wrote, txLen;
    assert(h.table.sendTo(fd, PEER_IP, 40000, payload[], 10, txBuf[], wrote,
            txLen) == SocketError.ok);
    assert(txLen > 0 && wrote == payload.length);

    // The emit marks the frame as seeded, once only.
    assert(h.table.takeTxChecksumSeed());
    assert(!h.table.takeTxChecksumSeed());

    assert(shim.stageTxBatched(txBuf[0 .. txLen], true));
    assert(shim.flushTx(16) == 1);
    assert(dev.txLogged == 1);
    auto log = &dev.txLog[0];
    assert(log.len == txLen);
    assert((log.flags & UK_NETBUF_F_PARTIAL_CSUM) != 0);
    // IPv4 with no options: the checksum range starts at the UDP header.
    assert(log.csumStart == ETH_HLEN + IPV4_HLEN_MIN);
    assert(log.csumOffset == 6);

    // The checksum field holds the seed: folded pseudo-header sum
    // with the datagram length term, not the full datagram checksum.
    immutable size_t udpStart = ETH_HLEN + IPV4_HLEN_MIN;
    immutable ushort field = cast(ushort)((log.bytes[udpStart + 6] << 8) | log.bytes[udpStart + 7]);
    assert(field == partialChecksumSeed(HOST_IP, PEER_IP, IPPROTO_UDP,
            cast(ushort)(log.len - udpStart)));
    assert(field != udpChecksum(HOST_IP, PEER_IP, log.bytes[udpStart .. log.len]));
    // Device model: the device adds the header and payload bytes to
    // the seed, complements once, and must match software. [Ticket f68a61f8b4]
    assert(checksumFold(checksumAdd(field,
            log.bytes[udpStart .. log.len])) == transportChecksum(HOST_IP,
            PEER_IP, IPPROTO_UDP, log.bytes[udpStart .. log.len]));
    // The IPv4 header checksum stays a complete software checksum.
    assert(verifyChecksum(log.bytes[ETH_HLEN .. udpStart]));
}

@("TX offload: TCP replies seed the checksum and netbuf metadata on submit")
unittest
{
    CsumMockDev dev;
    dev.mac.addrBytes = HOST_MAC;
    dev.features = UK_NETDEV_F_PARTIAL_CSUM;
    auto shim = NetdevShim.create(mockOps(dev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));

    static immutable ubyte[4] anyIp = [0, 0, 0, 0];
    CsumHarness h;
    initHarness(h, queue.supportsChecksumOffload());
    int listenFd = h.table.socket(SocketType.stream);
    assert(listenFd >= 0);
    assert(h.table.bind(listenFd, anyIp, 80) == SocketError.ok);
    assert(h.table.listen(listenFd, 4) == SocketError.ok);

    ubyte[64] frame;
    ubyte[2048] txBuf;
    immutable size_t synLen = buildTcpFrame(51000, 80, 1, 0, 0x02, false, frame[]);
    assert(synLen > 0);

    // Per-frame staging flags ride the TX ring slot by slot: the SYN-ACK
    // is seeded, an unstaged plain control frame is not.
    immutable size_t synAckLen = h.table.ingest(frame[0 .. synLen], 10, txBuf[]);
    assert(synAckLen > 0 && h.table.takeTxChecksumSeed());
    assert(queue.stageTxBatched(txBuf[0 .. synAckLen], true));
    static immutable ubyte[14] plain = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x11, 0x22, 0x33,
        0x08, 0x06
    ];
    assert(queue.stageTxBatched(plain[]));
    assert(queue.flushTx(16) == 2);
    assert(dev.txLogged == 2);

    auto synAck = &dev.txLog[0];
    assert(synAck.len == synAckLen);
    assert((synAck.flags & UK_NETBUF_F_PARTIAL_CSUM) != 0);
    assert(synAck.csumStart == ETH_HLEN + IPV4_HLEN_MIN);
    assert(synAck.csumOffset == 16);
    immutable size_t tcpStart = ETH_HLEN + IPV4_HLEN_MIN;
    immutable ushort field = cast(ushort)(
            (synAck.bytes[tcpStart + 16] << 8) | synAck.bytes[tcpStart + 17]);
    assert(field == partialChecksumSeed(HOST_IP, PEER_IP, IPPROTO_TCP,
            cast(ushort)(synAck.len - tcpStart)));
    // The frame checksum is not self-verifying: the device completes it.
    assert(transportChecksum(HOST_IP, PEER_IP, IPPROTO_TCP,
            synAck.bytes[tcpStart .. synAck.len]) != 0);
    assert(verifyChecksum(synAck.bytes[ETH_HLEN .. tcpStart]));

    // The second slot was staged without the seed flag: no metadata.
    auto ctl = &dev.txLog[1];
    assert((ctl.flags & UK_NETBUF_F_PARTIAL_CSUM) == 0);
    assert(ctl.csumStart == 0 && ctl.csumOffset == 0);
}

@("TX fallback: devices without PARTIAL_CSUM keep full software checksums")
unittest
{
    CsumMockDev dev;
    dev.mac.addrBytes = HOST_MAC;
    dev.features = 0; // no offload advertised
    auto shim = NetdevShim.create(mockOps(dev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());

    CsumHarness h;
    initHarness(h, shim.supportsChecksumOffload());
    assert(!h.stack.config.txChecksumOffload);
    int fd = h.table.socket(SocketType.dgram);
    assert(fd >= 0);
    assert(h.table.bind(fd, HOST_IP, 53) == SocketError.ok);

    static immutable ubyte[3] payload = [1, 2, 3];
    ubyte[2048] txBuf;
    size_t wrote, txLen;
    assert(h.table.sendTo(fd, PEER_IP, 40000, payload[], 10, txBuf[], wrote,
            txLen) == SocketError.ok);
    assert(txLen > 0);

    // No seed mark exists, so staging keeps the slot unmarked.
    assert(!h.table.takeTxChecksumSeed());
    assert(shim.stageTxBatched(txBuf[0 .. txLen], false));
    assert(shim.flushTx(16) == 1);
    assert(dev.txLogged == 1);
    auto log = &dev.txLog[0];
    assert(log.flags == 0 && log.csumStart == 0 && log.csumOffset == 0);

    // The frame carries a complete, wire-verifiable UDP checksum.
    immutable size_t udpStart = ETH_HLEN + IPV4_HLEN_MIN;
    assert(transportChecksum(HOST_IP, PEER_IP, IPPROTO_UDP, log.bytes[udpStart .. log.len]) == 0);
    assert(verifyChecksum(log.bytes[ETH_HLEN .. udpStart]));

    // Even a mistaken seed flag cannot mark a frame on this device:
    // the submit path checks the negotiated feature before metadata.
    assert(shim.stageTxBatched(txBuf[0 .. txLen], true));
    assert(shim.flushTx(16) == 1);
    assert(dev.txLogged == 2);
    assert((dev.txLog[1].flags & UK_NETBUF_F_PARTIAL_CSUM) == 0);
}

/// Builds one Ethernet/IPv4/TCP frame carrying payload bytes.
private size_t buildTcpDataFrame(ushort sp, ushort dp, uint seq, uint ack,
        ubyte tcpFlags, const(ubyte)[] payload, ubyte[] frame, ushort wnd = 16384)
{
    immutable size_t segLen = 20 + payload.length;
    immutable size_t frameLen = ETH_HLEN + IPV4_HLEN_MIN + segLen;
    if (frame.length < frameLen)
        return 0;

    EthHeader eth;
    eth.dstMac = HOST_MAC;
    eth.srcMac = PEER_MAC;
    eth.etherType(ETH_P_IP);

    Ipv4Header ip;
    ip.setVersionIhl(4, 5);
    ip.totalLength(cast(ushort)(IPV4_HLEN_MIN + segLen));
    ip.ttl = 64;
    ip.protocol = IPPROTO_TCP;
    ip.srcAddr = PEER_IP;
    ip.dstAddr = HOST_IP;

    TcpHeader th;
    th.srcPort(sp);
    th.dstPort(dp);
    th.seqNum(seq);
    th.ackNum(ack);
    th.setDataOffset(5);
    th.flags = tcpFlags;
    th.window(wnd);

    MutPacketSlice ethCur = MutPacketSlice(frame[0 .. ETH_HLEN]);
    MutPacketSlice ipCur = MutPacketSlice(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    MutPacketSlice tcpCur = MutPacketSlice(frame[ETH_HLEN + IPV4_HLEN_MIN .. frameLen]);
    if (!writeEthHeader(ethCur, eth) || !writeIpv4Header(ipCur, ip) || !writeTcpHeader(tcpCur, th))
        return 0;
    frame[ETH_HLEN + IPV4_HLEN_MIN + 20 .. frameLen] = payload[];

    immutable size_t tcpStart = ETH_HLEN + IPV4_HLEN_MIN;
    ushort ipCsum = internetChecksum(frame[ETH_HLEN .. tcpStart]);
    frame[ETH_HLEN + 10] = cast(ubyte)(ipCsum >> 8);
    frame[ETH_HLEN + 11] = cast(ubyte)(ipCsum & 0xFF);
    ushort tcpCsum = tcpChecksum(PEER_IP, HOST_IP, frame[tcpStart .. frameLen]);
    frame[tcpStart + 16] = cast(ubyte)(tcpCsum >> 8);
    frame[tcpStart + 17] = cast(ubyte)(tcpCsum & 0xFF);
    return frameLen;
}

@("TX multi-segment: empty sends drain the ring; every logged frame is checksum-clean")
unittest
{
    // EC2 regression (ticket f68a61f8b4): a response larger than one
    // MSS must reach the wire whole, and the second segment must keep
    // the same checksum discipline as the first. The sample hit a
    // stall here: one send queues the whole body but moves one
    // segment, so an empty-send pump flushes the rest.
    CsumMockDev dev;
    dev.mac.addrBytes = HOST_MAC;
    dev.features = UK_NETDEV_F_PARTIAL_CSUM;
    auto shim = NetdevShim.create(mockOps(dev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));

    static immutable ubyte[4] anyIp = [0, 0, 0, 0];
    CsumHarness h;
    initHarness(h, queue.supportsChecksumOffload());
    int listenFd = h.table.socket(SocketType.stream);
    assert(listenFd >= 0);
    assert(h.table.bind(listenFd, anyIp, 80) == SocketError.ok);
    assert(h.table.listen(listenFd, 4) == SocketError.ok);

    ubyte[256] frame;
    ubyte[2048] txBuf;
    immutable size_t tcpStart = ETH_HLEN + IPV4_HLEN_MIN;

    // Handshake: SYN, then SYN-ACK out.
    immutable size_t synLen = buildTcpFrame(51000, 80, 1, 0, 0x02, false, frame[]);
    assert(synLen > 0);
    size_t outLen = h.table.ingest(frame[0 .. synLen], 10, txBuf[]);
    assert(outLen > 0 && h.table.takeTxChecksumSeed());
    assert(queue.stageTxBatched(txBuf[0 .. outLen], true));
    assert(queue.flushTx(16) == 1);
    immutable uint saSeq = (cast(uint) dev.txLog[0].bytes[tcpStart + 4] << 24) | (
            cast(uint) dev.txLog[0].bytes[tcpStart + 5] << 16) | (
            cast(uint) dev.txLog[0].bytes[tcpStart + 6] << 8) | dev.txLog[0].bytes[tcpStart + 7];

    // A request that finishes the handshake and carries data.
    static immutable ubyte[21] request = cast(immutable(ubyte[21])) "GET /big/0 HTTP/1.1\r\n";
    immutable size_t reqLen = buildTcpDataFrame(51000, 80, 2, saSeq + 1, 0x18, request[], frame[]);
    assert(reqLen > 0);
    outLen = h.table.ingest(frame[0 .. reqLen], 20, txBuf[]);
    if (outLen > 0)
    {
        // A pure ACK rides out before the response exists.
        immutable bool ackSeed = h.table.takeTxChecksumSeed();
        assert(queue.stageTxBatched(txBuf[0 .. outLen], ackSeed));
        assert(queue.flushTx(16) >= 1);
    }

    int child;
    ubyte[4] peerIp;
    ushort peerPort;
    assert(h.table.accept(listenFd, child, peerIp, peerPort) == SocketError.ok);

    // One send queues the whole 1832-byte body and moves the first
    // full-MSS segment only.
    ubyte[1832] body;
    body[] = 'x';
    size_t wrote, txLen;
    assert(h.table.send(child, body[], 30, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == body.length && txLen > 0);
    assert(h.table.takeTxChecksumSeed());
    assert(queue.stageTxBatched(txBuf[0 .. txLen], true));
    assert(queue.flushTx(16) >= 1);

    // The pump drains the ring with empty sends.
    size_t extraFrames = 0;
    while (true)
    {
        size_t w2, t2;
        assert(h.table.send(child, null, 40, txBuf[], w2, t2) == SocketError.ok);
        if (t2 == 0)
            break;
        assert(h.table.takeTxChecksumSeed());
        assert(queue.stageTxBatched(txBuf[0 .. t2], true));
        assert(queue.flushTx(16) >= 1);
        extraFrames += 1;
    }
    assert(extraFrames == 1); // 1832 bytes = one MSS + one tail segment

    // Wire check per device model: an unmarked frame carries a full
    // self-verifying checksum; a marked frame carries exactly the
    // seed, flag, and geometry that the ENA rule completes. The IPv4
    // header checksum stays software-computed in both cases.
    size_t dataBytes;
    bool sawData = false;
    foreach (i; 0 .. dev.txLogged)
    {
        auto log = &dev.txLog[i];
        if (log.len < ETH_HLEN + IPV4_HLEN_MIN + 20 || log.bytes[12] != 0x08 || log.bytes[13]
                != 0x00)
            continue;
        assert(verifyChecksum(log.bytes[ETH_HLEN .. tcpStart]));
        immutable size_t ipLen = cast(size_t)(log.bytes[ETH_HLEN] & 0x0F) * 4;
        immutable size_t l4Start = ETH_HLEN + ipLen;
        immutable size_t doff = cast(size_t)(log.bytes[l4Start + 12] >> 4) * 4;
        immutable size_t totalLen = cast(size_t)(
                (cast(uint) log.bytes[ETH_HLEN + 2] << 8) | log.bytes[ETH_HLEN + 3]);
        dataBytes += totalLen - ipLen - doff;
        if (totalLen > ipLen + doff)
            sawData = true;
        if ((log.flags & UK_NETBUF_F_PARTIAL_CSUM) != 0)
        {
            assert(log.csumStart == l4Start);
            assert(log.csumOffset == 16);
            immutable ushort field = cast(ushort)(
                    (cast(uint) log.bytes[l4Start + 16] << 8) | log.bytes[l4Start + 17]);
            immutable size_t l4Len = totalLen - ipLen;
            assert(field == partialChecksumSeed(HOST_IP, PEER_IP, IPPROTO_TCP, cast(ushort) l4Len));
            // Device model: seed + bytes + one complement equals the
            // full software checksum. [Ticket f68a61f8b4]
            assert(checksumFold(checksumAdd(field,
                    log.bytes[l4Start .. l4Start + l4Len])) == transportChecksum(HOST_IP,
                    PEER_IP, IPPROTO_TCP, log.bytes[l4Start .. l4Start + l4Len]));
        }
        else
            assert(transportChecksum(HOST_IP, PEER_IP, IPPROTO_TCP,
                    log.bytes[l4Start .. log.len]) == 0);
    }
    assert(sawData);
    assert(dataBytes == body.length);
}

@("ACK flush: a pure ACK drains the next queued segment without help")
unittest
{
    // Ticket 7aaa4d588c (from ticket f68a61f8b4 run 3): before the
    // stack flushed on ACK, a queued tail segment waited for an empty
    // send, a persist timer, or a retransmit. On a LAN none of them
    // fires, so the response stalled. The ACK path must flush.
    CsumMockDev dev;
    dev.mac.addrBytes = HOST_MAC;
    dev.features = UK_NETDEV_F_PARTIAL_CSUM;
    auto shim = NetdevShim.create(mockOps(dev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));

    static immutable ubyte[4] anyIp = [0, 0, 0, 0];
    CsumHarness h;
    initHarness(h, queue.supportsChecksumOffload());
    int listenFd = h.table.socket(SocketType.stream);
    assert(listenFd >= 0);
    assert(h.table.bind(listenFd, anyIp, 80) == SocketError.ok);
    assert(h.table.listen(listenFd, 4) == SocketError.ok);

    ubyte[256] frame;
    ubyte[2048] txBuf;
    immutable size_t tcpStart = ETH_HLEN + IPV4_HLEN_MIN;

    immutable size_t synLen = buildTcpFrame(51000, 80, 1, 0, 0x02, false, frame[]);
    assert(synLen > 0);
    size_t outLen = h.table.ingest(frame[0 .. synLen], 10, txBuf[]);
    assert(outLen > 0 && h.table.takeTxChecksumSeed());
    assert(queue.stageTxBatched(txBuf[0 .. outLen], true));
    assert(queue.flushTx(16) == 1);
    immutable uint saSeq = (cast(uint) dev.txLog[0].bytes[tcpStart + 4] << 24) | (
            cast(uint) dev.txLog[0].bytes[tcpStart + 5] << 16) | (
            cast(uint) dev.txLog[0].bytes[tcpStart + 6] << 8) | dev.txLog[0].bytes[tcpStart + 7];

    static immutable ubyte[21] request = cast(immutable(ubyte[21])) "GET /big/0 HTTP/1.1\r\n";
    immutable size_t reqLen = buildTcpDataFrame(51000, 80, 2, saSeq + 1, 0x18, request[], frame[]);
    assert(reqLen > 0);
    outLen = h.table.ingest(frame[0 .. reqLen], 20, txBuf[]);
    if (outLen > 0)
    {
        immutable bool ackSeed = h.table.takeTxChecksumSeed();
        assert(queue.stageTxBatched(txBuf[0 .. outLen], ackSeed));
        assert(queue.flushTx(16) >= 1);
    }
    int child;
    ubyte[4] peerIp;
    ushort peerPort;
    assert(h.table.accept(listenFd, child, peerIp, peerPort) == SocketError.ok);

    ubyte[1832] body;
    body[] = 'x';
    size_t wrote, txLen;
    assert(h.table.send(child, body[], 30, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == body.length && txLen > 0);
    assert(h.table.takeTxChecksumSeed());
    assert(queue.stageTxBatched(txBuf[0 .. txLen], true));
    assert(queue.flushTx(16) >= 1);
    immutable size_t afterSend = dev.txLogged;

    // The client acknowledges the first segment only. Its own seq is
    // 23 after the 21-byte request. No send call happens here.
    immutable size_t ackLen = buildTcpFrame(51000, 80, 23, saSeq + 1 + 1460, 0x10, false, frame[]);
    assert(ackLen > 0);
    outLen = h.table.ingest(frame[0 .. ackLen], 40, txBuf[]);
    assert(outLen > 0);
    assert(h.table.takeTxChecksumSeed());
    assert(queue.stageTxBatched(txBuf[0 .. outLen], true));
    assert(queue.flushTx(16) >= 1);
    assert(dev.txLogged > afterSend);

    // The flushed frame carries the remaining 372 bytes with the
    // seed and geometry for its own length.
    auto log = &dev.txLog[dev.txLogged - 1];
    immutable size_t ipLen = cast(size_t)(log.bytes[ETH_HLEN] & 0x0F) * 4;
    immutable size_t l4Start = ETH_HLEN + ipLen;
    immutable size_t totalLen = cast(size_t)(
            (cast(uint) log.bytes[ETH_HLEN + 2] << 8) | log.bytes[ETH_HLEN + 3]);
    immutable size_t doff = cast(size_t)(log.bytes[l4Start + 12] >> 4) * 4;
    assert(totalLen - ipLen - doff == 1832 - 1460);
    immutable size_t l4Len = totalLen - ipLen;
    immutable ushort field = cast(ushort)(
            (cast(uint) log.bytes[l4Start + 16] << 8) | log.bytes[l4Start + 17]);
    assert(field == partialChecksumSeed(HOST_IP, PEER_IP, IPPROTO_TCP, cast(ushort) l4Len));
    assert(verifyChecksum(log.bytes[ETH_HLEN .. l4Start]));

    // The ring is drained: an empty send writes nothing.
    size_t w2, t2;
    assert(h.table.send(child, null, 50, txBuf[], w2, t2) == SocketError.ok);
    assert(t2 == 0);
}

// ---------------------------------------------------------------------------
// TSO4 negotiation and GSO emission (ticket 81e97e63fb)
// ---------------------------------------------------------------------------

/// Runs SYN, SYN-ACK, and a request that completes the handshake, then
/// accepts the child. peerWnd sizes the peer advertisement for window
/// tests. Returns the sequence number the child assigns to response
/// bytes (the SYN-ACK sequence plus one).
private uint gsoHandshake(ref CsumHarness h, ref NetdevQueue queue, ref CsumMockDev dev,
        ubyte[] frame, ubyte[] txBuf, out int child, ushort peerWnd = 16384)
{
    static immutable ubyte[4] anyIp = [0, 0, 0, 0];
    immutable size_t tcpStart = ETH_HLEN + IPV4_HLEN_MIN;

    int listenFd = h.table.socket(SocketType.stream);
    assert(listenFd >= 0);
    assert(h.table.bind(listenFd, anyIp, 80) == SocketError.ok);
    assert(h.table.listen(listenFd, 4) == SocketError.ok);

    immutable size_t synLen = buildTcpFrame(51000, 80, 1, 0, 0x02, false, frame[]);
    assert(synLen > 0);
    size_t outLen = h.table.ingest(frame[0 .. synLen], 10, txBuf[]);
    assert(outLen > 0 && h.table.takeTxOffload().seed);
    assert(queue.stageTxBatched(txBuf[0 .. outLen], true));
    assert(queue.flushTx(16) == 1);
    immutable uint saSeq = (cast(uint) dev.txLog[0].bytes[tcpStart + 4] << 24) | (
            cast(uint) dev.txLog[0].bytes[tcpStart + 5] << 16) | (
            cast(uint) dev.txLog[0].bytes[tcpStart + 6] << 8) | dev.txLog[0].bytes[tcpStart + 7];

    static immutable ubyte[21] request = cast(immutable(ubyte[21])) "GET /big/0 HTTP/1.1\r\n";
    immutable size_t reqLen = buildTcpDataFrame(51000, 80, 2, saSeq + 1, 0x18,
            request[], frame[], peerWnd);
    assert(reqLen > 0);
    outLen = h.table.ingest(frame[0 .. reqLen], 20, txBuf[]);
    if (outLen > 0)
    {
        immutable bool ackSeed = h.table.takeTxOffload().seed;
        assert(queue.stageTxBatched(txBuf[0 .. outLen], ackSeed));
        assert(queue.flushTx(16) >= 1);
    }
    ubyte[4] peerIp;
    ushort peerPort;
    assert(h.table.accept(listenFd, child, peerIp, peerPort) == SocketError.ok);
    return saSeq + 1;
}

@("TSO negotiation: supportsSegmentOffload mirrors TSO4, and queues refuse GSO without it")
unittest
{
    // A device without TSO4: shim and queue mirror the absence, and a
    // GSO stage request is refused outright.
    CsumMockDev dev;
    dev.mac.addrBytes = HOST_MAC;
    dev.features = UK_NETDEV_F_PARTIAL_CSUM;
    auto shim = NetdevShim.create(mockOps(dev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(!shim.supportsSegmentOffload());
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));
    assert(!queue.supportsSegmentOffload());
    static immutable ubyte[14] plain = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x11, 0x22, 0x33,
        0x08, 0x06
    ];
    assert(!queue.stageTxGso(plain[], true, 1460));

    // A device with TSO4: both mirrors report it.
    CsumMockDev tsoDev;
    tsoDev.mac.addrBytes = HOST_MAC;
    tsoDev.features = UK_NETDEV_F_PARTIAL_CSUM | UK_NETDEV_F_TSO4;
    auto tsoShim = NetdevShim.create(mockOps(tsoDev),
            UkAllocator.createDefault(), PlatformClock.createDefault());
    assert(tsoShim.init(64, 64, 1, 1));
    assert(tsoShim.supportsSegmentOffload());
    NetdevQueue tsoQueue;
    assert(tsoShim.bindQueue(0, tsoQueue));
    assert(tsoQueue.supportsSegmentOffload());
}

@("TSO emission: a multi-MSS body leaves as one GSO frame with header and segment geometry")
unittest
{
    CsumMockDev dev;
    dev.mac.addrBytes = HOST_MAC;
    dev.features = UK_NETDEV_F_PARTIAL_CSUM | UK_NETDEV_F_TSO4;
    auto shim = NetdevShim.create(mockOps(dev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));

    CsumHarness h;
    initHarness(h, true, true);
    ubyte[256] frame;
    ubyte[3072] txBuf;
    int child;
    immutable uint base = gsoHandshake(h, queue, dev, frame[], txBuf[], child);
    immutable size_t logged = dev.txLogged;

    // One send of a 1832-byte body: above one MSS, inside the GSO cap,
    // so one frame carries the whole body.
    ubyte[1832] body;
    body[] = 'x';
    size_t wrote, txLen;
    assert(h.table.send(child, body[], 30, txBuf[], wrote, txLen) == SocketError.ok);
    assert(wrote == body.length && txLen == body.length + 54);
    immutable mark = h.table.takeTxOffload();
    assert(mark.seed && mark.gsoTcp4 && mark.gsoSize == 1460);
    assert(queue.stageTxGso(txBuf[0 .. txLen], mark.seed, mark.gsoSize));
    assert(queue.flushTx(16) == 1);
    assert(dev.txLogged == logged + 1);

    auto gso = &dev.txLog[logged];
    assert((gso.flags & UK_NETBUF_F_GSO_TCPV4) != 0);
    assert((gso.flags & UK_NETBUF_F_PARTIAL_CSUM) != 0);
    assert(gso.gsoSize == 1460);
    assert(gso.headerLen == ETH_HLEN + IPV4_HLEN_MIN + 20);
    assert(gso.csumStart == ETH_HLEN + IPV4_HLEN_MIN && gso.csumOffset == 16);

    // The frame is a legal first segment: full IPv4 length, matching
    // header checksum, PSH with the sequence at the connection base.
    immutable size_t tcpStart = ETH_HLEN + IPV4_HLEN_MIN;
    immutable size_t totalLen = cast(size_t)(
            (cast(uint) gso.bytes[ETH_HLEN + 2] << 8) | gso.bytes[ETH_HLEN + 3]);
    assert(totalLen == IPV4_HLEN_MIN + 20 + body.length);
    assert(gso.len == ETH_HLEN + totalLen);
    assert(verifyChecksum(gso.bytes[ETH_HLEN .. tcpStart]));
    immutable uint seq = (cast(uint) gso.bytes[tcpStart + 4] << 24) | (
            cast(uint) gso.bytes[tcpStart + 5] << 16) | (
            cast(uint) gso.bytes[tcpStart + 6] << 8) | gso.bytes[tcpStart + 7];
    assert(seq == base);
    assert((gso.bytes[tcpStart + 13] & 0x1F) == 0x18); // PSH + ACK
    assert(gso.bytes[tcpStart + 20 .. gso.len] == body[]);

    // The wire field holds the first segment's seed: the device
    // rebuilds every cut segment's checksum itself.
    immutable ushort field = cast(ushort)(
            (cast(uint) gso.bytes[tcpStart + 16] << 8) | gso.bytes[tcpStart + 17]);
    assert(field == partialChecksumSeed(HOST_IP, PEER_IP, IPPROTO_TCP, cast(ushort)(20 + 1460)));

    // Nothing is left queued: the merge replaced the second frame.
    size_t w2, t2;
    assert(h.table.send(child, null, 50, txBuf[], w2, t2) == SocketError.ok);
    assert(t2 == 0);
}

@("TSO window cap: a peer window of one MSS keeps the plain single-segment frame")
unittest
{
    CsumMockDev dev;
    dev.mac.addrBytes = HOST_MAC;
    dev.features = UK_NETDEV_F_PARTIAL_CSUM | UK_NETDEV_F_TSO4;
    auto shim = NetdevShim.create(mockOps(dev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));

    CsumHarness h;
    initHarness(h, true, true);
    ubyte[256] frame;
    ubyte[3072] txBuf;
    int child;
    cast(void) gsoHandshake(h, queue, dev, frame[], txBuf[], child, 1460);
    immutable size_t logged = dev.txLogged;

    ubyte[1832] body;
    body[] = 'y';
    size_t wrote, txLen;
    assert(h.table.send(child, body[], 30, txBuf[], wrote, txLen) == SocketError.ok);
    assert(txLen == 1460 + 54); // the window caps the run at one segment
    immutable mark = h.table.takeTxOffload();
    assert(mark.seed && !mark.gsoTcp4 && mark.gsoSize == 0);
    assert(queue.stageTxBatched(txBuf[0 .. txLen], mark.seed));
    assert(queue.flushTx(16) == 1);
    auto frame0 = &dev.txLog[logged];
    assert((frame0.flags & UK_NETBUF_F_GSO_TCPV4) == 0);
    assert(frame0.gsoSize == 0 && frame0.headerLen == 0);
}

@("TSO fallback: without TSO4 the per-MSS frames stay exactly as before")
unittest
{
    // Same body, same send calls as the emission test, on a device
    // that negotiates checksums only: two plain frames, no GSO marks
    // anywhere.
    CsumMockDev dev;
    dev.mac.addrBytes = HOST_MAC;
    dev.features = UK_NETDEV_F_PARTIAL_CSUM;
    auto shim = NetdevShim.create(mockOps(dev), UkAllocator.createDefault(),
            PlatformClock.createDefault());
    assert(shim.init(64, 64, 1, 1));
    assert(shim.start());
    NetdevQueue queue;
    assert(shim.bindQueue(0, queue));

    CsumHarness h;
    initHarness(h, true, false);
    ubyte[256] frame;
    ubyte[3072] txBuf;
    int child;
    cast(void) gsoHandshake(h, queue, dev, frame[], txBuf[], child);
    immutable size_t logged = dev.txLogged;

    ubyte[1832] body;
    body[] = 'x';
    size_t wrote, txLen;
    assert(h.table.send(child, body[], 30, txBuf[], wrote, txLen) == SocketError.ok);
    assert(txLen == 1460 + 54);
    assert(!h.table.takeTxOffload().gsoTcp4);
    assert(queue.stageTxBatched(txBuf[0 .. txLen], true));
    assert(queue.flushTx(16) == 1);

    // The empty-send pump flushes the tail as before.
    size_t w2, t2;
    assert(h.table.send(child, null, 40, txBuf[], w2, t2) == SocketError.ok);
    assert(t2 == 372 + 54);
    assert(!h.table.takeTxOffload().gsoTcp4);
    assert(queue.stageTxBatched(txBuf[0 .. t2], true));
    assert(queue.flushTx(16) == 1);

    assert(dev.txLogged == logged + 2);
    foreach (i; logged .. dev.txLogged)
    {
        assert((dev.txLog[i].flags & UK_NETBUF_F_GSO_TCPV4) == 0);
        assert(dev.txLog[i].gsoSize == 0 && dev.txLog[i].headerLen == 0);
    }
    assert(dev.txLog[logged].len == 1460 + 54);
    assert(dev.txLog[logged + 1].len == 372 + 54);
}
