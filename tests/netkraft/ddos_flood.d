/// Deterministic host flood simulation tests for NetdevShim and netkraft.net.classify
/// (ticket 9a8bf6d9f5).
module netkraft.ddos_flood;

import core.stdc.stdlib : free, malloc;
import netkraft.meta.config : TestLimits;
import netkraft.net.classify : ClassifyVerdict, DEFAULT_POLICY_FLOWS, PolicyState, QUIC_DCID_LEN, QUIC_RETRY_SCID_LEN,
    QUIC_RETRY_TOKEN_LEN, SYN_COOKIE_FRAME_LEN, UDP_TOKEN_LEN, UDP_TOKEN_VERSION, writeUdpToken;
import netkraft.net.wire.endian : readU32BE, writeU16BE, writeU32BE;
import netkraft.net.wire.headers : TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN,
    parseEthHeader, parseIpv4Header, parseTcpHeader;
import netkraft.net.flow_table : FlowTuple;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp.endpoint : TcpEndpointT;
import netkraft.net.udp.endpoint : UdpEndpointT;
import netkraft.net.wire.checksum : internetChecksum, transportChecksum;

import netkraft.net.wire.headers : ETH_HLEN, ETH_P_ARP, ETH_P_IP, EthHeader, IPPROTO_TCP, IPPROTO_UDP,
    IPV4_HLEN_MIN, Ipv4Header, TCP_HLEN_MIN, TcpHeader, UDP_HLEN, UdpHeader,
    writeEthHeader, writeIpv4Header, writeTcpHeader, writeUdpHeader;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;
import netkraft.plat.unikraft.alloc : UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : NetdevShim, TX_IMMEDIATE_MAX_BYTES, UK_NETDEV_STATUS_MORE,
    UK_NETDEV_STATUS_SUCCESS, UkHwAddr, UkNetbuf, UkNetdevConf, UkNetdevInfo, UkNetdevOps;
import netkraft.plat.unikraft.ring : DEFAULT_RING_CAPACITY, PacketRing, RxTier;
import netkraft.posix.socket : SocketError, SocketTableT, SocketType;

private __gshared ulong mockClockNs = 1_700_000_000_000_000_000UL;
private __gshared NetdevShim sharedShim;
private __gshared PolicyState sharedPolicy;
private __gshared Ipv4Stack sharedStack;
private __gshared UdpEndpointT!TestLimits sharedUdp;
private __gshared TcpEndpointT!TestLimits sharedTcp;
private __gshared SocketTableT!TestLimits sharedTable;

private ulong readMockNs() @trusted @nogc nothrow
{
    return mockClockNs;
}

private struct MockNetbuf
{
    void* data;
    void* allocation;
    ushort len;
}

private struct MockFloodNic
{
    UkHwAddr mac;
    ushort mtu = 1500;
    PacketRing!512 rxWire;
    PacketRing!256 txWire;
    bool configured;
    bool started;
}

private __gshared MockFloodNic sharedNic;

private int floodInfoGet(void* dev, UkNetdevInfo* info) @system @nogc nothrow
{
    info.maxRxQueues = 1;
    info.maxTxQueues = 1;
    info.maxMtu = 1500;
    info.nbEncapTx = 0;
    info.nbEncapRx = 0;
    info.ioAlign = 8;
    info.features = 0;
    return 0;
}

private int floodConfigure(void* dev, const(UkNetdevConf)* conf) @system @nogc nothrow
{
    auto nic = cast(MockFloodNic*) dev;
    if (nic is null || conf is null || conf.nbRxQueues != 1 || conf.nbTxQueues != 1)
        return -1;
    nic.configured = true;
    return 0;
}

private int floodRxqConf(void* dev, ushort qid, ushort nbDesc, void* alloc) @system @nogc nothrow
{
    return qid == 0 ? 0 : -1;
}

private int floodTxqConf(void* dev, ushort qid, ushort nbDesc, void* alloc) @system @nogc nothrow
{
    return qid == 0 ? 0 : -1;
}

private int floodStart(void* dev) @system @nogc nothrow
{
    auto nic = cast(MockFloodNic*) dev;
    if (nic is null || !nic.configured)
        return -1;
    nic.started = true;
    return 0;
}

private int floodStop(void* dev) @system @nogc nothrow
{
    auto nic = cast(MockFloodNic*) dev;
    if (nic !is null)
        nic.started = false;
    return 0;
}

private int floodHwaddrGet(void* dev, UkHwAddr* addr) @system @nogc nothrow
{
    auto nic = cast(MockFloodNic*) dev;
    if (nic is null || addr is null)
        return -1;
    *addr = nic.mac;
    return 0;
}

private ushort floodMtuGet(void* dev) @system @nogc nothrow
{
    auto nic = cast(MockFloodNic*) dev;
    return nic is null ? 0 : nic.mtu;
}

private UkNetbuf* floodAllocNetbuf(void* dev, void* allocator, size_t len,
        ushort headroom, ushort alignBytes) @system @nogc nothrow
{
    auto buf = cast(MockNetbuf*) malloc(MockNetbuf.sizeof);
    if (buf is null)
        return null;
    immutable size_t cap = len + headroom;
    auto mem = cast(ubyte*) malloc(cap == 0 ? 1 : cap);
    if (mem is null)
    {
        free(buf);
        return null;
    }
    buf.allocation = mem;
    buf.data = mem + headroom;
    buf.len = 0;
    return cast(UkNetbuf*) buf;
}

private void floodFreeNetbuf(void* dev, UkNetbuf* pkt) @system @nogc nothrow
{
    auto buf = cast(MockNetbuf*) pkt;
    if (buf is null)
        return;
    if (buf.allocation !is null)
        free(buf.allocation);
    free(buf);
}

private void* floodNetbufData(UkNetbuf* pkt) @system @nogc nothrow
{
    auto buf = cast(MockNetbuf*) pkt;
    return buf is null ? null : buf.data;
}

private ushort floodNetbufLen(UkNetbuf* pkt) @system @nogc nothrow
{
    auto buf = cast(MockNetbuf*) pkt;
    return buf is null ? 0 : buf.len;
}

private void floodNetbufSetLen(UkNetbuf* pkt, ushort len) @system @nogc nothrow
{
    auto buf = cast(MockNetbuf*) pkt;
    if (buf !is null)
        buf.len = len;
}

private int floodRxOne(void* dev, ushort qid, UkNetbuf** pkt) @system @nogc nothrow
{
    auto nic = cast(MockFloodNic*) dev;
    if (nic is null || qid != 0 || pkt is null || !nic.started)
        return -1;
    if (nic.rxWire.empty())
        return 0;

    ubyte[2048] tmp;
    size_t len;
    ulong ts;
    if (!nic.rxWire.popCopy(tmp[], len, ts))
        return 0;

    auto nb = floodAllocNetbuf(dev, null, len, 0, 8);
    if (nb is null)
        return -1;
    auto raw = cast(ubyte*) floodNetbufData(nb);
    foreach (i; 0 .. len)
        raw[i] = tmp[i];
    floodNetbufSetLen(nb, cast(ushort) len);
    *pkt = nb;

    int flags = UK_NETDEV_STATUS_SUCCESS;
    if (!nic.rxWire.empty())
        flags |= UK_NETDEV_STATUS_MORE;
    return flags;
}

private int floodTxOne(void* dev, ushort qid, UkNetbuf* pkt) @system @nogc nothrow
{
    auto nic = cast(MockFloodNic*) dev;
    if (nic is null || qid != 0 || pkt is null || !nic.started)
        return -1;
    auto data = cast(const(ubyte)*) floodNetbufData(pkt);
    immutable ushort len = floodNetbufLen(pkt);
    if (data is null || len == 0 || !nic.txWire.push(data[0 .. len]))
        return -1;
    floodFreeNetbuf(dev, pkt);
    return UK_NETDEV_STATUS_SUCCESS;
}

private void setupFloodHarness(uint tsSec, out uint outTsSec) @system @nogc nothrow
{
    sharedNic = MockFloodNic.init;
    sharedNic.mac.addrBytes = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    mockClockNs = cast(ulong) tsSec * 1_000_000_000UL;
    outTsSec = tsSec;

    PlatformClock clk = PlatformClock.createDefault();
    clk.setHooks(&readMockNs, &readMockNs);

    UkNetdevOps ops;
    ops.devHandle = &sharedNic;
    ops.infoGetFn = &floodInfoGet;
    ops.configureFn = &floodConfigure;
    ops.rxqConfigureFn = &floodRxqConf;
    ops.txqConfigureFn = &floodTxqConf;
    ops.startFn = &floodStart;
    ops.stopFn = &floodStop;
    ops.hwaddrGetFn = &floodHwaddrGet;
    ops.mtuGetFn = &floodMtuGet;
    ops.rxOneFn = &floodRxOne;
    ops.txOneFn = &floodTxOne;
    ops.allocNetbufFn = &floodAllocNetbuf;
    ops.netbufDataFn = &floodNetbufData;
    ops.netbufLengthFn = &floodNetbufLen;
    ops.netbufSetLengthFn = &floodNetbufSetLen;
    ops.freeNetbufFn = &floodFreeNetbuf;

    sharedShim.stop();
    sharedShim.resetStats();
    sharedShim.setInspectBudget(0);
    sharedShim.attachPolicy(null);
    sharedShim.setDriver(ops, UkAllocator.createDefault(), clk);
    assert(sharedShim.init(64, 64, 1, 1));
    assert(sharedShim.start());

    sharedPolicy = PolicyState.init;
}

private size_t buildUdpFrame(const ref ubyte[4] srcIp, ushort sport,
        const ref ubyte[4] dstIp, ushort dport, const(ubyte)[] payload, ubyte[] outBuf) @safe @nogc nothrow
{
    immutable size_t udpLen = UDP_HLEN + payload.length;
    immutable size_t ipTotal = IPV4_HLEN_MIN + udpLen;
    immutable size_t total = ETH_HLEN + ipTotal;
    if (outBuf.length < total)
        return 0;

    EthHeader eh;
    eh.dstMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    eh.srcMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    eh.etherType(ETH_P_IP);

    Ipv4Header ih;
    ih.setVersionIhl(4, 5);
    ih.totalLength(cast(ushort) ipTotal);
    ih.ttl = 64;
    ih.protocol = IPPROTO_UDP;
    ih.srcAddr = srcIp;
    ih.dstAddr = dstIp;

    UdpHeader uh;
    uh.srcPort(sport);
    uh.dstPort(dport);
    uh.length(cast(ushort) udpLen);

    MutPacketSlice ms = MutPacketSlice(outBuf);
    assert(writeEthHeader(ms, eh));
    assert(writeIpv4Header(ms, ih));
    assert(writeUdpHeader(ms, uh));
    foreach (i; 0 .. payload.length)
        outBuf[ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN + i] = payload[i];

    immutable ushort ipSum = internetChecksum(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    writeU16BE(outBuf[ETH_HLEN + 10 .. ETH_HLEN + 12], ipSum);

    immutable ushort l4Sum = transportChecksum(srcIp, dstIp, IPPROTO_UDP,
            outBuf[ETH_HLEN + IPV4_HLEN_MIN .. total]);
    writeU16BE(outBuf[ETH_HLEN + IPV4_HLEN_MIN + 6 .. ETH_HLEN + IPV4_HLEN_MIN + 8], l4Sum);
    return total;
}

private size_t buildTcpFrame(const ref ubyte[4] srcIp, ushort sport,
        const ref ubyte[4] dstIp, ushort dport, ubyte flags, ubyte[] outBuf) @safe @nogc nothrow
{
    immutable size_t ipTotal = IPV4_HLEN_MIN + TCP_HLEN_MIN;
    immutable size_t total = ETH_HLEN + ipTotal;
    if (outBuf.length < total)
        return 0;

    EthHeader eh;
    eh.dstMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    eh.srcMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    eh.etherType(ETH_P_IP);

    Ipv4Header ih;
    ih.setVersionIhl(4, 5);
    ih.totalLength(cast(ushort) ipTotal);
    ih.ttl = 64;
    ih.protocol = IPPROTO_TCP;
    ih.srcAddr = srcIp;
    ih.dstAddr = dstIp;

    TcpHeader th;
    th.srcPort(sport);
    th.dstPort(dport);
    th.seqNum(100);
    th.ackNum(1);
    th.setDataOffset(5);
    th.flags = flags;
    th.window(8192);

    MutPacketSlice ms = MutPacketSlice(outBuf);
    assert(writeEthHeader(ms, eh));
    assert(writeIpv4Header(ms, ih));
    assert(writeTcpHeader(ms, th));

    immutable ushort ipSum = internetChecksum(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    writeU16BE(outBuf[ETH_HLEN + 10 .. ETH_HLEN + 12], ipSum);

    immutable ushort tcpSum = transportChecksum(srcIp, dstIp, IPPROTO_TCP,
            outBuf[ETH_HLEN + IPV4_HLEN_MIN .. total]);
    writeU16BE(outBuf[ETH_HLEN + IPV4_HLEN_MIN + 16 .. ETH_HLEN + IPV4_HLEN_MIN + 18], tcpSum);
    return total;
}

private size_t buildArpFrame(ubyte[] outBuf) @safe @nogc nothrow
{
    if (outBuf.length < 42)
        return 0;
    EthHeader eh;
    eh.dstMac = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    eh.srcMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    eh.etherType(ETH_P_ARP);
    MutPacketSlice ms = MutPacketSlice(outBuf);
    assert(writeEthHeader(ms, eh));
    foreach (i; ETH_HLEN .. 42)
        outBuf[i] = 0;
    return 42;
}

@("Flood test: 95% low/bad flood + 5% paid UDP tokens has 0% paid drop and zero copy on drops")
unittest
{
    uint tsSec;
    setupFloodHarness(1_700_000_100U, tsSec);

    static immutable ubyte[16] key1 = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
        0x1c, 0x1d, 0x1e, 0x1f,
    ];
    sharedPolicy.udpTokenEnabled = true;
    sharedPolicy.installKey(1, key1, 0);
    sharedShim.attachPolicy(&sharedPolicy);

    immutable ubyte[4] dstIp = [10, 0, 2, 15];
    immutable ubyte[4] paidSrcIp = [10, 0, 2, 50];
    immutable ubyte[4] floodSrcIp = [10, 0, 9, 99];

    ubyte[256] frame;
    uint paidCount = 0;
    uint badCount = 0;
    uint lowCount = 0;

    foreach (i; 0 .. 200)
    {
        if (i % 20 == 0)
        {
            immutable ushort sport = cast(ushort)(50000 + paidCount);
            auto tup = FlowTuple.fromBytes(dstIp, 7, paidSrcIp, sport, IPPROTO_UDP);
            ubyte[20] payload;
            assert(writeUdpToken(payload[0 .. UDP_TOKEN_LEN], tup,
                    ClassifyVerdict.high, 1, tsSec, key1));
            payload[16] = 0x50; // 'P'
            payload[17] = cast(ubyte) paidCount;
            immutable size_t n = buildUdpFrame(paidSrcIp, sport, dstIp, 7, payload[], frame[]);
            assert(sharedNic.rxWire.push(frame[0 .. n]));
            paidCount++;
        }
        else if (i % 2 == 0)
        {
            // Bad frame: forged UDP token MAC -> ClassifyVerdict.drop.
            ubyte[20] forged;
            forged[0] = UDP_TOKEN_VERSION;
            forged[1] = ClassifyVerdict.high;
            forged[3] = 1;
            forged[16] = cast(ubyte) i;
            immutable size_t n = buildUdpFrame(floodSrcIp,
                    cast(ushort)(30000 + i), dstIp, 7, forged[], frame[]);
            assert(sharedNic.rxWire.push(frame[0 .. n]));
            badCount++;
        }
        else
        {
            // Untokened UDP frame -> ClassifyVerdict.low (overflows 64-slot low ring).
            ubyte[8] untokened;
            untokened[0] = 0x00;
            untokened[1] = cast(ubyte) i;
            immutable size_t n = buildUdpFrame(floodSrcIp,
                    cast(ushort)(40000 + i), dstIp, 7, untokened[], frame[]);
            assert(sharedNic.rxWire.push(frame[0 .. n]));
            lowCount++;
        }
    }
    assert(paidCount == 10);
    assert(badCount == 90);
    assert(lowCount == 100);

    immutable size_t admitted = sharedShim.pollRx(64, 256);
    assert(!sharedShim.hasIoError());
    assert(sharedNic.rxWire.empty());

    const st = sharedShim.stats();
    assert(st.rxInspected == 200);
    assert(st.rxClassifiedDrop == 90);
    assert(st.rxAdmittedByTier[RxTier.high] == 10);
    assert(st.rxAdmittedByTier[RxTier.low] == DEFAULT_RING_CAPACITY);
    assert(st.rxDroppedRingFull[RxTier.low] == 100 - DEFAULT_RING_CAPACITY);
    assert(admitted == 10 + DEFAULT_RING_CAPACITY);
    // Zero PacketRing copies on dropped or shed packets.
    assert(st.rxRingCopies == admitted);

    // Weighted priority drain serves high first (8:1 quantum against low):
    // 8 high -> 1 low (anti-starvation yield) -> remaining 2 high -> remaining 63 low.
    ubyte[2048] rxBuf;
    size_t rxLen;
    ulong tsNs;
    RxTier tier;
    uint paidPopped = 0;
    uint lowPopped = 0;
    foreach (step; 0 .. 10 + DEFAULT_RING_CAPACITY)
    {
        assert(sharedShim.recvPacketTiered(rxBuf[], rxLen, tsNs, tier));
        if (step < 8 || step == 9 || step == 10)
        {
            assert(tier == RxTier.high);
            assert(rxBuf[ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN + 16] == 0x50);
            assert(rxBuf[ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN + 17] == cast(ubyte) paidPopped);
            paidPopped++;
        }
        else
        {
            assert(tier == RxTier.low);
            lowPopped++;
        }
    }
    assert(paidPopped == 10);
    assert(lowPopped == DEFAULT_RING_CAPACITY);
    assert(sharedShim.rxPending() == 0);
}

@("Adaptive shedding rises cleanly across loadLevel 0..3")
unittest
{
    uint tsSec;
    setupFloodHarness(1_700_000_200U, tsSec);

    static immutable ubyte[16] key1 = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ];
    sharedPolicy.udpTokenEnabled = true;
    sharedPolicy.installKey(1, key1, 0);
    sharedShim.attachPolicy(&sharedPolicy);

    immutable ubyte[4] dstIp = [10, 0, 2, 15];
    immutable ubyte[4] peerIp = [10, 0, 2, 60];
    ubyte[256] frame;

    // Level 2: drops low untokened UDP & SYN, keeps normal established ACK & paid high.
    sharedPolicy.setLoadLevel(2);
    ubyte[8] plainUdp = [0, 1, 2, 3, 4, 5, 6, 7];
    size_t nLow = buildUdpFrame(peerIp, 41001, dstIp, 7, plainUdp[], frame[]);
    assert(sharedNic.rxWire.push(frame[0 .. nLow]));
    size_t nSyn = buildTcpFrame(peerIp, 41002, dstIp, 80, 0x02, frame[]);
    assert(sharedNic.rxWire.push(frame[0 .. nSyn]));
    size_t nAck = buildTcpFrame(peerIp, 41003, dstIp, 80, 0x10, frame[]);
    assert(sharedNic.rxWire.push(frame[0 .. nAck]));

    auto tup = FlowTuple.fromBytes(dstIp, 7, peerIp, 41004, IPPROTO_UDP);
    ubyte[20] paidPayload;
    assert(writeUdpToken(paidPayload[0 .. UDP_TOKEN_LEN], tup,
            ClassifyVerdict.high, 1, tsSec, key1));
    size_t nHigh = buildUdpFrame(peerIp, 41004, dstIp, 7, paidPayload[], frame[]);
    assert(sharedNic.rxWire.push(frame[0 .. nHigh]));

    assert(sharedShim.pollRx(32, 32) == 2);
    assert(sharedShim.stats().rxClassifiedDrop == 2);
    assert(sharedShim.rxPendingTier(RxTier.high) == 1);
    assert(sharedShim.rxPendingTier(RxTier.normal) == 1);
    assert(sharedShim.rxPendingTier(RxTier.low) == 0);

    ubyte[2048] tmp;
    size_t tmpLen;
    ulong tmpTs;
    while (sharedShim.recvPacket(tmp[], tmpLen, tmpTs))
    {
    }

    // Level 3: drops both low and normal (TCP ACK), keeps control (ARP) and paid high.
    sharedShim.resetStats();
    sharedPolicy.setLoadLevel(3);
    assert(sharedNic.rxWire.push(frame[0 .. buildTcpFrame(peerIp, 41003, dstIp, 80, 0x10, frame[])]));
    size_t nArp = buildArpFrame(frame[]);
    assert(sharedNic.rxWire.push(frame[0 .. nArp]));
    assert(sharedNic.rxWire.push(frame[0 .. buildUdpFrame(peerIp, 41004, dstIp,
                7, paidPayload[], frame[])]));

    assert(sharedShim.pollRx(32, 32) == 2);
    assert(sharedShim.stats().rxClassifiedDrop == 1);
    assert(sharedShim.stats().rxRingCopies == 2);
    assert(sharedShim.rxPendingTier(RxTier.control) == 1);
    assert(sharedShim.rxPendingTier(RxTier.high) == 1);
    assert(sharedShim.rxPendingTier(RxTier.normal) == 0);
}

@("App flow ban drops next packet immediately with zero PacketRing copy")
unittest
{
    uint tsSec;
    setupFloodHarness(1_700_000_300U, tsSec);
    sharedShim.attachPolicy(&sharedPolicy);

    immutable ubyte[4] dstIp = [10, 0, 2, 15];
    immutable ubyte[4] abusiveIp = [10, 0, 8, 8];
    auto tup = FlowTuple.fromBytes(dstIp, 80, abusiveIp, 55555, IPPROTO_TCP);

    ubyte[256] frame;
    immutable size_t n = buildTcpFrame(abusiveIp, 55555, dstIp, 80, 0x10, frame[]);

    // Packet 1 admitted before ban.
    assert(sharedNic.rxWire.push(frame[0 .. n]));
    assert(sharedShim.pollRx(16, 16) == 1);
    assert(sharedShim.stats().rxRingCopies == 1);
    ubyte[2048] tmp;
    size_t tmpLen;
    ulong tmpTs;
    assert(sharedShim.recvPacket(tmp[], tmpLen, tmpTs));

    // App bans flow -> packet 2 drops in pollRx with zero copy.
    assert(sharedPolicy.banFlow(tup, 0));
    assert(sharedNic.rxWire.push(frame[0 .. n]));
    assert(sharedShim.pollRx(16, 16) == 0);
    assert(sharedShim.stats().rxClassifiedDrop == 1);
    assert(sharedShim.stats().rxRingCopies == 1);
    assert(sharedShim.rxPending() == 0);

    // Unbanning restores admission.
    assert(sharedPolicy.removeFlow(tup));
    assert(sharedNic.rxWire.push(frame[0 .. n]));
    assert(sharedShim.pollRx(16, 16) == 1);
    assert(sharedShim.stats().rxRingCopies == 2);
}

@("txImmediate transmits <= 96 byte control packets while TX ring is full")
unittest
{
    uint tsSec;
    setupFloodHarness(1_700_000_400U, tsSec);

    // Saturate txRing with 64 normal data frames without flushing.
    ubyte[128] bigFrame = 0x44;
    foreach (i; 0 .. DEFAULT_RING_CAPACITY)
    {
        bigFrame[0] = cast(ubyte) i;
        assert(sharedShim.stageTx(bigFrame[]));
    }
    assert(!sharedShim.stageTx(bigFrame[]));
    assert(sharedShim.txPending() == DEFAULT_RING_CAPACITY);
    assert(sharedNic.txWire.empty());

    // Immediate control frame (64 B <= 96 B) bypasses full txRing directly to driver.
    ubyte[64] ctrl;
    ctrl[0 .. 4] = [0xde, 0xad, 0xbe, 0xef];
    assert(sharedShim.txImmediate(ctrl[]));
    assert(sharedShim.stats().txImmediateSent == 1);
    assert(sharedShim.txPending() == DEFAULT_RING_CAPACITY);
    assert(sharedNic.txWire.count() == 1);

    // Oversized (97 B) or empty control slice is rejected cleanly.
    ubyte[TX_IMMEDIATE_MAX_BYTES + 1] tooBig = 0x11;
    assert(!sharedShim.txImmediate(tooBig[]));
    assert(!sharedShim.txImmediate(ctrl[0 .. 0]));
    assert(sharedShim.stats().txImmediateFailed == 2);

    ubyte[256] wired;
    size_t wiredLen;
    ulong ts;
    assert(sharedNic.txWire.popCopy(wired[], wiredLen, ts));
    assert(wiredLen == 64 && wired[0 .. 4] == ctrl[0 .. 4]);
}

@("End-to-end SocketTable UDP echo keeps 100% paid traffic under 95% bad/low flood")
unittest
{
    uint tsSec;
    setupFloodHarness(1_700_000_500U, tsSec);

    static immutable ubyte[16] key1 = [
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c,
        0x3d, 0x3e, 0x3f, 0x40,
    ];
    sharedPolicy.udpTokenEnabled = true;
    sharedPolicy.setLoadLevel(2); // Drops low untokened flood; keeps paid high.
    sharedPolicy.installKey(1, key1, 0);
    sharedShim.attachPolicy(&sharedPolicy);

    Ipv4Config cfg;
    cfg.localIp = [10, 0, 2, 15];
    cfg.netmask = [255, 255, 255, 0];
    cfg.localMac = sharedShim.macAddress();
    cfg.mtu = sharedShim.mtu();
    assert(sharedStack.init(cfg));
    sharedUdp = UdpEndpointT!TestLimits.init;
    sharedTcp = TcpEndpointT!TestLimits.init;
    assert(sharedTable.link(&sharedStack, &sharedUdp, &sharedTcp));

    // Seed ARP cache for paid client so sendTo emits Ethernet frames directly.
    immutable ubyte[4] paidIp = [10, 0, 2, 2];
    immutable ubyte[6] paidMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    sharedStack.arp.update(paidIp, paidMac, cast(ulong) tsSec * 1000UL);

    int echoFd = sharedTable.socket(SocketType.dgram);
    assert(echoFd >= 0);
    static immutable ubyte[4] anyIp = [0, 0, 0, 0];
    assert(sharedTable.bind(echoFd, anyIp, 7) == SocketError.ok);

    immutable ubyte[4] floodIp = [10, 0, 7, 7];
    ubyte[256] frame;
    ubyte[2048] rxBuf;
    ubyte[2048] txBuf;
    ubyte[256] echoBuf;

    // 100 packets: 5% (5) paid UDP echo requests mixed into 95% forged/low flood.
    uint expectedPaid = 0;
    foreach (i; 0 .. 100)
    {
        if (i % 20 == 0)
        {
            immutable ushort sport = cast(ushort)(60000 + expectedPaid);
            auto tup = FlowTuple.fromBytes(cfg.localIp, 7, paidIp, sport, IPPROTO_UDP);
            ubyte[24] payload;
            assert(writeUdpToken(payload[0 .. UDP_TOKEN_LEN], tup,
                    ClassifyVerdict.high, 1, tsSec, key1));
            payload[16 .. 20] = [0x45, 0x43, 0x48, cast(ubyte) expectedPaid];
            immutable size_t n = buildUdpFrame(paidIp, sport, cfg.localIp, 7, payload[], frame[]);
            assert(sharedNic.rxWire.push(frame[0 .. n]));
            expectedPaid++;
        }
        else if (i % 2 == 0)
        {
            ubyte[20] forged;
            forged[0] = UDP_TOKEN_VERSION;
            forged[1] = ClassifyVerdict.high;
            immutable size_t n = buildUdpFrame(floodIp, cast(ushort)(20000 + i),
                    cfg.localIp, 7, forged[], frame[]);
            assert(sharedNic.rxWire.push(frame[0 .. n]));
        }
        else
        {
            ubyte[8] plain = 0;
            immutable size_t n = buildUdpFrame(floodIp, cast(ushort)(21000 + i),
                    cfg.localIp, 7, plain[], frame[]);
            assert(sharedNic.rxWire.push(frame[0 .. n]));
        }
    }

    assert(sharedShim.pollRx(64, 128) == expectedPaid);
    assert(sharedShim.stats().rxClassifiedDrop == 95);
    assert(sharedShim.stats().rxRingCopies == expectedPaid);

    size_t rxLen;
    ulong tsNs;
    immutable ulong nowMs = cast(ulong) tsSec * 1000UL;
    while (sharedShim.recvPacket(rxBuf[], rxLen, tsNs))
    {
        immutable size_t txLen = sharedTable.ingest(rxBuf[0 .. rxLen], nowMs, txBuf[]);
        if (txLen > 0)
            assert(sharedShim.stageTxBatched(txBuf[0 .. txLen]));

        size_t n;
        ubyte[4] srcIp;
        ushort srcPort;
        while (sharedTable.recvFrom(echoFd, echoBuf[], n, srcIp, srcPort) == SocketError.ok && n > 0)
        {
            size_t wrote, replyLen;
            assert(sharedTable.sendTo(echoFd, srcIp, srcPort, echoBuf[0 .. n],
                    nowMs, txBuf[], wrote, replyLen) == SocketError.ok);
            assert(sharedShim.stageTxBatched(txBuf[0 .. replyLen]));
        }
    }
    assert(sharedShim.flushAllTx() == expectedPaid);
    assert(sharedNic.txWire.count() == expectedPaid);

    foreach (k; 0 .. expectedPaid)
    {
        ubyte[256] outPkt;
        size_t outLen;
        ulong outTs;
        assert(sharedNic.txWire.popCopy(outPkt[], outLen, outTs));
        assert(outLen == ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN + 24);
        assert(outPkt[ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN + 16 .. ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN + 20] == [
            0x45, 0x43, 0x48, cast(ubyte) k
        ]);
    }
}

private size_t buildTcpSeqFrame(const ref ubyte[4] srcIp, ushort sport,
        const ref ubyte[4] dstIp, ushort dport, uint seqNum, uint ackNum,
        ubyte flags, const(ubyte)[] payload, ubyte[] outBuf) @safe @nogc nothrow
{
    immutable size_t ipTotal = IPV4_HLEN_MIN + TCP_HLEN_MIN + payload.length;
    immutable size_t total = ETH_HLEN + ipTotal;
    if (outBuf.length < total)
        return 0;

    EthHeader eh;
    eh.dstMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    eh.srcMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    eh.etherType(ETH_P_IP);

    Ipv4Header ih;
    ih.setVersionIhl(4, 5);
    ih.totalLength(cast(ushort) ipTotal);
    ih.ttl = 64;
    ih.protocol = IPPROTO_TCP;
    ih.srcAddr = srcIp;
    ih.dstAddr = dstIp;

    TcpHeader th;
    th.srcPort(sport);
    th.dstPort(dport);
    th.seqNum(seqNum);
    th.ackNum(ackNum);
    th.setDataOffset(5);
    th.flags = flags;
    th.window(8192);

    MutPacketSlice ms = MutPacketSlice(outBuf);
    assert(writeEthHeader(ms, eh));
    assert(writeIpv4Header(ms, ih));
    assert(writeTcpHeader(ms, th));
    if (payload.length > 0)
        outBuf[ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN .. total] = payload[];

    immutable ushort ipSum = internetChecksum(outBuf[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    writeU16BE(outBuf[ETH_HLEN + 10 .. ETH_HLEN + 12], ipSum);

    immutable ushort tcpSum = transportChecksum(srcIp, dstIp, IPPROTO_TCP,
            outBuf[ETH_HLEN + IPV4_HLEN_MIN .. total]);
    writeU16BE(outBuf[ETH_HLEN + IPV4_HLEN_MIN + 16 .. ETH_HLEN + IPV4_HLEN_MIN + 18], tcpSum);
    return total;
}

@(
        "SYN-flood protects established paid TCP flow, admits SYN-cookie handshake, and honors table.banFlow")
unittest
{
    uint tsSec;
    setupFloodHarness(1_700_000_600U, tsSec);
    immutable ulong nowMs = cast(ulong) tsSec * 1000UL;

    static immutable ubyte[16] tcpKey = [
        0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c,
        0x4d, 0x4e, 0x4f, 0x50,
    ];
    sharedPolicy.installKey(1, tcpKey, 0);

    Ipv4Config cfg;
    cfg.localIp = [10, 0, 2, 15];
    cfg.netmask = [255, 255, 255, 0];
    cfg.localMac = sharedShim.macAddress();
    cfg.mtu = sharedShim.mtu();
    Ipv4Stack freshStack;
    sharedStack = freshStack;
    assert(sharedStack.init(cfg));
    sharedUdp = UdpEndpointT!TestLimits.init;
    sharedTcp = TcpEndpointT!TestLimits.init;
    sharedTable = SocketTableT!TestLimits.init;
    assert(sharedTable.link(&sharedStack, &sharedUdp, &sharedTcp));
    sharedTable.attachPolicy(&sharedPolicy);

    immutable ubyte[4] paidIp = [10, 0, 2, 2];
    immutable ubyte[4] browserIp = [10, 0, 2, 3];
    immutable ubyte[6] cliMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    sharedStack.arp.update(paidIp, cliMac, nowMs);
    sharedStack.arp.update(browserIp, cliMac, nowMs);

    int listenFd = sharedTable.socket(SocketType.stream);
    assert(listenFd >= 0);
    static immutable ubyte[4] anyIp = [0, 0, 0, 0];
    assert(sharedTable.bind(listenFd, anyIp, 443) == SocketError.ok);
    assert(sharedTable.listen(listenFd, 4) == SocketError.ok);

    // 1. Establish one paid TCP connection before attack and promote it to high.
    ubyte[256] frame;
    ubyte[2048] txBuf;
    size_t synLen = buildTcpSeqFrame(paidIp, 51000, cfg.localIp, 443, 1000, 0,
            TCP_SYN, null, frame[]);
    size_t synAckLen = sharedTable.ingest(frame[0 .. synLen], nowMs, txBuf[]);
    assert(synAckLen > 0);

    PacketSlice ps = PacketSlice(txBuf[0 .. synAckLen]);
    EthHeader eh;
    Ipv4Header ih;
    TcpHeader synAckHdr;
    assert(parseEthHeader(ps, eh) && parseIpv4Header(ps, ih) && parseTcpHeader(ps, synAckHdr));
    assert(synAckHdr.isSyn() && synAckHdr.isAck());

    size_t ackLen = buildTcpSeqFrame(paidIp, 51000, cfg.localIp, 443, 1001,
            synAckHdr.seqNum() + 1U, TCP_ACK, null, frame[]);
    assert(sharedTable.ingest(frame[0 .. ackLen], nowMs, txBuf[]) == 0);

    int paidFd;
    ubyte[4] peerIpOut;
    ushort peerPortOut;
    assert(sharedTable.accept(listenFd, paidFd, peerIpOut, peerPortOut) == SocketError.ok);
    assert(sharedTable.promoteFlow(paidFd, ClassifyVerdict.high, 0));

    // 2. Enable SYN cookies + loadLevel 2 and launch 150 spoofed SYNs alongside paid data + 1 browser SYN.
    sharedPolicy.synCookieEnabled = true;
    sharedPolicy.setLoadLevel(2);
    sharedShim.attachPolicy(&sharedPolicy);
    sharedShim.resetStats();

    foreach (i; 0 .. 150)
    {
        immutable ubyte[4] spoofIp = [
            10, 1, cast(ubyte)(i >> 8), cast(ubyte)(1 + (i & 0x7F))
        ];
        immutable size_t f = buildTcpSeqFrame(spoofIp, cast(ushort)(30000 + i),
                cfg.localIp, 443, 5000 + i, 0, TCP_SYN, null, frame[]);
        assert(sharedNic.rxWire.push(frame[0 .. f]));
    }
    static immutable ubyte[4] paidData = ['P', 'A', 'I', 'D'];
    size_t paidDataLen = buildTcpSeqFrame(paidIp, 51000, cfg.localIp, 443,
            1001, synAckHdr.seqNum() + 1U, TCP_ACK | TCP_PSH, paidData[], frame[]);
    assert(sharedNic.rxWire.push(frame[0 .. paidDataLen]));

    size_t browserSynLen = buildTcpSeqFrame(browserIp, 52000, cfg.localIp, 443,
            7000, 0, TCP_SYN, null, frame[]);
    assert(sharedNic.rxWire.push(frame[0 .. browserSynLen]));

    // Inspect all 152 packets: only the 1 paid packet copies into PacketRing.
    immutable size_t admitted = sharedShim.pollRx(64, 200);
    assert(!sharedShim.hasIoError());
    assert(admitted == 1);
    assert(sharedShim.stats().rxInspected == 152);
    assert(sharedShim.stats().rxClassifiedDrop == 151);
    assert(sharedShim.stats().rxRingCopies == 1);
    assert(sharedShim.stats().synCookieTxImmediate == 151);
    assert(sharedNic.txWire.count() == 151);

    // Drain paid packet from RxTier.high into SocketTable and verify intact data.
    ubyte[2048] rxBuf;
    size_t rxLen;
    ulong tsNs;
    RxTier tier;
    assert(sharedShim.recvPacketTiered(rxBuf[], rxLen, tsNs, tier));
    assert(tier == RxTier.high);
    // The paid push is the child's first in-order data segment: RFC 1122
    // delayed ACK holds its ACK for a later frame (ticket 85f7fd8cdb).
    assert(sharedTable.ingest(rxBuf[0 .. rxLen], nowMs, txBuf[]) == 0);
    assert(sharedTable.pendingAckOf(paidFd));
    ubyte[32] recvData;
    size_t recvN;
    assert(sharedTable.recv(paidFd, recvData[], recvN) == SocketError.ok);
    assert(recvN == 4 && recvData[0 .. 4] == paidData[]);

    // Extract the browser's stateless 58-byte SYN-ACK cookie from txWire.
    uint browserCookieIsn = 0;
    bool foundBrowserCookie = false;
    while (!sharedNic.txWire.empty())
    {
        ubyte[256] outPkt;
        size_t outLen;
        ulong outTs;
        assert(sharedNic.txWire.popCopy(outPkt[], outLen, outTs));
        assert(outLen == SYN_COOKIE_FRAME_LEN);
        if (outPkt[ETH_HLEN + 16 .. ETH_HLEN + 20] == browserIp[])
        {
            readU32BE(outPkt[ETH_HLEN + IPV4_HLEN_MIN + 4 .. ETH_HLEN + IPV4_HLEN_MIN + 8],
                    browserCookieIsn);
            foundBrowserCookie = true;
        }
    }
    assert(foundBrowserCookie);

    // Browser completes handshake with stateless cookie ACK + piggybacked request.
    static immutable ubyte[5] httpReq = ['G', 'E', 'T', ' ', '/'];
    size_t cookieAckLen = buildTcpSeqFrame(browserIp, 52000, cfg.localIp, 443,
            7001, browserCookieIsn + 1U, TCP_ACK | TCP_PSH, httpReq[], frame[]);
    assert(sharedNic.rxWire.push(frame[0 .. cookieAckLen]));
    assert(sharedShim.pollRx(64, 64) == 1);
    assert(sharedShim.recvPacketTiered(rxBuf[], rxLen, tsNs, tier));
    assert(tier == RxTier.high);
    assert(sharedTable.ingest(rxBuf[0 .. rxLen], nowMs + 100, txBuf[]) > 0);

    int browserFd;
    assert(sharedTable.accept(listenFd, browserFd, peerIpOut, peerPortOut) == SocketError.ok);
    assert(peerIpOut == browserIp && peerPortOut == 52000);
    assert(sharedTable.recv(browserFd, recvData[], recvN) == SocketError.ok);
    assert(recvN == 5 && recvData[0 .. 5] == httpReq[]);

    // 3. App-driven SocketTable.banFlow cuts off abusive flow on next packet with zero copy.
    assert(sharedTable.banFlow(paidFd));
    immutable ulong prevCopies = sharedShim.stats().rxRingCopies;
    size_t bannedSeg = buildTcpSeqFrame(paidIp, 51000, cfg.localIp, 443, 1005,
            synAckHdr.seqNum() + 1U, TCP_ACK | TCP_PSH, paidData[], frame[]);
    assert(sharedNic.rxWire.push(frame[0 .. bannedSeg]));
    assert(sharedShim.pollRx(16, 16) == 0);
    assert(sharedShim.stats().rxRingCopies == prevCopies);
}

@(
        "QUIC flood keeps 0% paid drops across Wi-Fi to 5G roaming, drops forged CIDs zero-copy, and emits stateless Retry")
unittest
{
    uint tsSec;
    setupFloodHarness(1_700_000_700U, tsSec);
    immutable ulong nowMs = cast(ulong) tsSec * 1000UL;

    static immutable ubyte[16] qKey = [
        0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c,
        0x6d, 0x6e, 0x6f, 0x70,
    ];
    sharedPolicy.installKey(5, qKey, 0);
    sharedPolicy.quicEnabled = true;
    sharedPolicy.quicPort = 443;
    sharedPolicy.setLoadLevel(2);

    Ipv4Config cfg;
    cfg.localIp = [10, 0, 2, 15];
    cfg.netmask = [255, 255, 255, 0];
    cfg.localMac = sharedShim.macAddress();
    cfg.mtu = sharedShim.mtu();
    Ipv4Stack freshStack;
    sharedStack = freshStack;
    assert(sharedStack.init(cfg));
    sharedUdp = UdpEndpointT!TestLimits.init;
    sharedTcp = TcpEndpointT!TestLimits.init;
    sharedTable = SocketTableT!TestLimits.init;
    assert(sharedTable.link(&sharedStack, &sharedUdp, &sharedTcp));

    sharedShim.attachPolicy(&sharedPolicy);
    sharedUdp.attachPolicy(&sharedPolicy);

    immutable ubyte[4] wifiIp = [192, 0, 2, 11];
    immutable ubyte[4] cellIp = [198, 51, 100, 77];
    immutable ubyte[6] cliMac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    sharedStack.arp.update(wifiIp, cliMac, nowMs);
    sharedStack.arp.update(cellIp, cliMac, nowMs);

    static immutable ubyte[4] anyIp = [0, 0, 0, 0];
    int quicFd = sharedTable.socket(SocketType.dgram);
    assert(quicFd >= 0);
    assert(sharedTable.bind(quicFd, anyIp, 443) == SocketError.ok);

    ubyte[QUIC_DCID_LEN] paidDcid;
    assert(sharedUdp.issueQuicDcid(ClassifyVerdict.high, 0x13579BDFU, nowMs, paidDcid));
    ubyte[24] paidShort;
    paidShort[0] = 0x43;
    paidShort[1 .. 1 + QUIC_DCID_LEN] = paidDcid[];
    paidShort[1 + QUIC_DCID_LEN .. $] = 0x77;

    static immutable ubyte[8] initOrigDcid = [1, 2, 3, 4, 5, 6, 7, 8];
    static immutable ubyte[8] initCliScid = [
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28
    ];
    ubyte[32] initPayload;
    size_t ipPos = 0;
    initPayload[ipPos++] = 0xC3;
    writeU32BE(initPayload[ipPos .. ipPos + 4], 1);
    ipPos += 4;
    initPayload[ipPos++] = 8;
    initPayload[ipPos .. ipPos + 8] = initOrigDcid[];
    ipPos += 8;
    initPayload[ipPos++] = 8;
    initPayload[ipPos .. ipPos + 8] = initCliScid[];
    ipPos += 8;
    initPayload[ipPos++] = 0;

    ubyte[256] frame;
    // 100 packets: 5 paid QUIC short-header (3 on Wi-Fi, 2 roaming on 5G), 75 forged CIDs, 20 tokenless Initials.
    uint paidIdx = 0;
    uint initCount = 0;
    foreach (i; 0 .. 100)
    {
        if (i % 20 == 0)
        {
            immutable bool roamed = paidIdx >= 3;
            immutable ubyte[4] sIp = roamed ? cellIp : wifiIp;
            immutable ushort sPort = roamed ? cast(ushort)(62000 + paidIdx) : 51000;
            immutable size_t n = buildUdpFrame(sIp, sPort, cfg.localIp, 443, paidShort[], frame[]);
            assert(sharedNic.rxWire.push(frame[0 .. n]));
            paidIdx++;
        }
        else if (initCount < 20 && i % 5 == 1)
        {
            immutable size_t n = buildUdpFrame(wifiIp, cast(ushort)(53000 + initCount),
                    cfg.localIp, 443, initPayload[0 .. ipPos], frame[]);
            assert(sharedNic.rxWire.push(frame[0 .. n]));
            initCount++;
        }
        else
        {
            ubyte[24] forgedShort = paidShort;
            forgedShort[10] ^= 0xFF;
            immutable size_t n = buildUdpFrame(cellIp, cast(ushort)(40000 + i),
                    cfg.localIp, 443, forgedShort[], frame[]);
            assert(sharedNic.rxWire.push(frame[0 .. n]));
        }
    }
    assert(paidIdx == 5);
    assert(initCount == 20);

    immutable size_t admitted = sharedShim.pollRx(64, 128);
    assert(admitted == 5);
    assert(sharedShim.stats().rxInspected == 100);
    assert(sharedShim.stats().rxClassifiedDrop == 95);
    assert(sharedShim.stats().rxRingCopies == 5);
    assert(sharedShim.stats().quicRetryTxImmediate == 20);
    assert(sharedNic.txWire.count() == 20);

    // Drain all 5 paid short-header packets and ingest to bound UDP socket.
    ubyte[2048] rxBuf;
    ubyte[2048] txBuf;
    ubyte[256] udata;
    size_t rxLen;
    ulong tsNs;
    RxTier tier;
    foreach (_; 0 .. 5)
    {
        assert(sharedShim.recvPacketTiered(rxBuf[], rxLen, tsNs, tier));
        assert(tier == RxTier.high);
        assert(sharedTable.ingest(rxBuf[0 .. rxLen], nowMs, txBuf[]) == 0);
        size_t pLen;
        ubyte[4] pIp;
        ushort pPort;
        assert(sharedTable.recvFrom(quicFd, udata[], pLen, pIp, pPort) == SocketError.ok);
        assert(pLen == 24);
    }

    // Pop first Retry packet (for client port 53000) <= 96 bytes and complete Retry Initial #2.
    ubyte[256] retryPkt;
    size_t retryLen;
    ulong retryTs;
    assert(sharedNic.txWire.popCopy(retryPkt[], retryLen, retryTs));
    assert(retryLen <= TX_IMMEDIATE_MAX_BYTES);

    immutable size_t qOff = ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN;
    immutable ubyte dOut = retryPkt[qOff + 5];
    immutable size_t sOff = qOff + 6 + dOut;
    immutable ubyte sOut = retryPkt[sOff];
    assert(sOut == QUIC_RETRY_SCID_LEN);
    const(ubyte)[] srvScid = retryPkt[sOff + 1 .. sOff + 1 + sOut];
    const(ubyte)[] rTok = retryPkt[sOff + 1 + sOut .. sOff + 1 + sOut + QUIC_RETRY_TOKEN_LEN];

    ubyte[64] init2;
    size_t q = 0;
    init2[q++] = 0xC3;
    writeU32BE(init2[q .. q + 4], 1);
    q += 4;
    init2[q++] = sOut;
    init2[q .. q + sOut] = srvScid[];
    q += sOut;
    init2[q++] = 8;
    init2[q .. q + 8] = initCliScid[];
    q += 8;
    init2[q++] = QUIC_RETRY_TOKEN_LEN;
    init2[q .. q + QUIC_RETRY_TOKEN_LEN] = rTok[];
    q += QUIC_RETRY_TOKEN_LEN;

    immutable size_t init2Len = buildUdpFrame(wifiIp, 53000, cfg.localIp, 443,
            init2[0 .. q], frame[]);
    assert(sharedNic.rxWire.push(frame[0 .. init2Len]));
    assert(sharedShim.pollRx(16, 16) == 1);
    assert(sharedShim.recvPacketTiered(rxBuf[], rxLen, tsNs, tier));
    assert(tier == RxTier.high);
    assert(sharedTable.ingest(rxBuf[0 .. rxLen], nowMs + 50, txBuf[]) == 0);
    size_t ulen;
    ubyte[4] srcIp;
    ushort sport;
    assert(sharedTable.recvFrom(quicFd, udata[], ulen, srcIp, sport) == SocketError.ok);
    assert(ulen == q && srcIp == wifiIp && sport == 53000);
}
