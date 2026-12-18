module netkraft.guest;

version (Unikraft)  : import netkraft.meta.config : RuntimeLimits;
import netkraft.net.classify : computeUdpTokenMac, ctEq64, PolicyState,
    readU64BE, UDP_TOKEN_LEN, UDP_TOKEN_VERSION;
import netkraft.net.flow_table : FlowTuple;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp.endpoint : TcpEndpointT;
import netkraft.net.udp.endpoint : UdpEndpointT;
import netkraft.net.wire.endian : readU16BE, readU32BE;
import netkraft.net.wire.headers : IPPROTO_UDP;
import netkraft.plat.unikraft.alloc : UkAllocator, UkAllocOps;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : bindUnikraftNetdev, NetdevShim, UkNetdevOps;
import netkraft.posix.epoll : EPOLL_OUT, POLL_NVAL, POLL_OUT;
import netkraft.posix.socket;

@safe @nogc nothrow:

// posix_netsock driver self-test (tests/unikraft/posix_selftest.c):
// drives the registered AF_INET driver through the real posix calls.
extern (C) int netkraft_posix_selftest();

// D-side poll/epoll/fcntl entries the C glue calls (epoll.d).
extern (C) int uk_posix_fcntl_setfl(int fd, int flags);
extern (C) short uk_posix_poll_one(int fd);
extern (C) uint uk_posix_epoll_events(int fd);

private __gshared NetdevShim device;
private __gshared PlatformClock clock;
private __gshared Ipv4Stack stack;
private __gshared UdpEndpointT!RuntimeLimits udp;
private __gshared TcpEndpointT!RuntimeLimits tcp;
private __gshared SocketTableT!RuntimeLimits table;
private __gshared Ipv4Stack stack2;
private __gshared UdpEndpointT!RuntimeLimits udp2;
private __gshared TcpEndpointT!RuntimeLimits tcp2;
private __gshared SocketTableT!RuntimeLimits table2;
private __gshared ubyte[2048] rxBuffer;
private __gshared ubyte[2048] txBuffer;
private __gshared ubyte[2048] echoBuffer;

/// Both echo listeners use port 7 (RFC 862 echo). The QEMU gate peer
/// addresses the UDP echo with a datagram and the TCP echo with a full
/// handshake, one data exchange, and an orderly close.
private enum ushort ECHO_PORT = 7;
private enum ushort DDOS_CTRL_PORT = 7007;
private enum ushort DDOS_GATE_KEY_ID = 1;
private static immutable ubyte[16] DDOS_GATE_KEY = [
    0x6e, 0x65, 0x74, 0x6b, 0x72, 0x61, 0x66, 0x74, 0x64, 0x64, 0x6f, 0x73,
    0x6b, 0x65, 0x79, 0x31,
];
private static immutable ubyte[4] GUEST_LOCAL_IP = [10, 0, 2, 15];

private __gshared PolicyState ddosPolicy;
private __gshared int udpEchoFd = -1;
private __gshared int ddosCtrlFd = -1;
private __gshared int tcpListenFd = -1;
private __gshared int[table.MAX_TCP_SOCKETS] tcpChildren;
private __gshared size_t childCount;
private static immutable ubyte[4] ANY_IP = [0, 0, 0, 0];

version (UKALLOCPOOL)
{
    // Per-queue 2 MiB-backed ukallocpool binding [Ticket 30f5e4b2de].
    // The pool glue lives in tests/unikraft/pool_glue.c; the generic
    // uk_alloc wrappers from the plat allocator ABI (alloc_abi.c) drive
    // the pool handle, so RX/TX netbuf allocation and release run
    // entirely through the per-queue pool: owner-CPU takes are lock-free
    // LIFO, and foreign-CPU releases take the cross-CPU ingress path.
    private extern (C) @nogc nothrow
    {
        int netkraft_pin_poller_cpu0();
        void netkraft_lockstat_tick(ulong nowMs);
        void* netkraft_netbuf_pool_create(uint objCount, size_t objLen, size_t objAlign);
        void* netkraft_uk_malloc(void* a, size_t size);
        void* netkraft_uk_calloc(void* a, size_t nmemb, size_t size);
        void* netkraft_uk_memalign(void* a, size_t alignment, size_t size);
        void netkraft_uk_free(void* a, void* ptr);
    }

    private void* poolAlloc(void* ctx, size_t size) @system @nogc nothrow
    {
        return netkraft_uk_malloc(ctx, size);
    }

    private void* poolCalloc(void* ctx, size_t nmemb, size_t size) @system @nogc nothrow
    {
        return netkraft_uk_calloc(ctx, nmemb, size);
    }

    private void* poolMemalign(void* ctx, size_t alignment, size_t size) @system @nogc nothrow
    {
        return netkraft_uk_memalign(ctx, alignment, size);
    }

    private void poolFree(void* ctx, void* ptr) @system @nogc nothrow
    {
        netkraft_uk_free(ctx, ptr);
    }

    private bool bindNetbufPools() @trusted
    {
        enum POOL_OBJECTS = 512;
        // Covers one netbuf struct or one driver buffer: MTU + 18 +
        // encap headroom, with slack for the negotiated MTU.
        enum POOL_OBJLEN = 4096;
        // virtio-net ioalign is page-granular; the pool object
        // alignment must divide it.
        enum POOL_OBJALIGN = 4096;

        // The poller is the sole taker: pin it to cpu0 so the pools'
        // owner (stamped at creation and re-confirmed below) matches
        // the CPU that runs the queues.
        if (netkraft_pin_poller_cpu0() != 0)
            return false;
        void* rxRaw = netkraft_netbuf_pool_create(POOL_OBJECTS, POOL_OBJLEN, POOL_OBJALIGN);
        void* txRaw = netkraft_netbuf_pool_create(POOL_OBJECTS, POOL_OBJLEN, POOL_OBJALIGN);
        if (rxRaw is null || txRaw is null)
            return false;
        UkAllocOps rxOps;
        rxOps.ctx = rxRaw;
        rxOps.allocFn = &poolAlloc;
        rxOps.callocFn = &poolCalloc;
        rxOps.memalignFn = &poolMemalign;
        rxOps.freeFn = &poolFree;
        UkAllocOps txOps = rxOps;
        txOps.ctx = txRaw;
        return device.bindRxQueuePool(0, UkAllocator.fromOps(rxOps))
            && device.bindTxQueuePool(0, UkAllocator.fromOps(txOps));
    }
}

extern (C) int netkraft_guest_init() @trusted
{
    UkNetdevOps ops;
    if (!bindUnikraftNetdev(0, ops))
        return -1;
    clock = PlatformClock.createDefault();
    device.setDriver(ops, UkAllocator.createDefault(), clock);
    version (UKALLOCPOOL)
    {
        // Bind the per-queue pools before init(): the driver rings
        // then allocate every netbuf from them. [Ticket 30f5e4b2de]
        if (!bindNetbufPools())
            return -20;
    }
    if (!device.init() || !device.start())
        return -2;

    Ipv4Config cfg;
    cfg.localIp = [10, 0, 2, 15];
    cfg.netmask = [255, 255, 255, 0];
    cfg.localMac = device.macAddress();
    cfg.mtu = device.mtu();
    // Negotiate TX checksum offload once at bring-up from the cached
    // device features (ticket f68a61f8b4). A device without the bit
    // keeps the software checksum path.
    cfg.txChecksumOffload = device.supportsChecksumOffload();
    // No GSO here: this guest stages through the shim byte ring, which
    // has no segmentation offload path. [Ticket 81e97e63fb]
    cfg.txSegmentOffload = false;
    if (cfg.localMac != [0x52, 0x54, 0x00, 0x12, 0x34, 0x56] || !stack.init(cfg))
        return -3;
    if (!table.link(&stack, &udp, &tcp))
        return -4;
    // Wire the posix_netsock AF_INET driver to this descriptor table so
    // socket(2)/bind(2)/poll(2)/epoll(7)/fcntl(2) calls reach netkraft.
    registerPosixTable!RuntimeLimits(&table, &glueFlush);

    // Exercise the registered driver before opening the listeners.
    // The self-test's first socket(2) is netkraft descriptor 0, the
    // slot the driver data encoding used to read as a creation
    // failure, and every call crosses the C glue into the D bridge.
    if (netkraft_posix_selftest() != 0)
        return -8;

    // Confirm the poll, epoll, and fcntl entries read the one bound
    // table: an open UDP descriptor reports writable, an unheld
    // descriptor reports gone, and fcntl accepts the open one.
    int probe = table.socket(SocketType.dgram);
    if (probe < 0)
        return -9;
    if (uk_posix_fcntl_setfl(probe, 0) != 0)
        return -10;
    if (uk_posix_poll_one(probe) != POLL_OUT)
        return -11;
    if (uk_posix_epoll_events(probe) != EPOLL_OUT)
        return -12;
    if (uk_posix_poll_one(64) != POLL_NVAL)
        return -13;
    size_t probeTx;
    table.close(probe, clock.monotonicMs(), txBuffer[], probeTx);

    // Prepare shared DDoS PolicyState for authenticated QEMU benchmark control
    // while leaving device.activePolicy() null at boot for baseline conformance.
    ddosPolicy.udpTokenEnabled = true;
    ddosPolicy.installKey(DDOS_GATE_KEY_ID, DDOS_GATE_KEY, 0);

    // UDP echo listener on port 7.
    udpEchoFd = table.socket(SocketType.dgram);
    if (udpEchoFd < 0 || table.bind(udpEchoFd, ANY_IP, ECHO_PORT) != SocketError.ok)
        return -5;

    // Authenticated DDoS control socket on port 7007.
    ddosCtrlFd = table.socket(SocketType.dgram);
    if (ddosCtrlFd < 0 || table.bind(ddosCtrlFd, ANY_IP, DDOS_CTRL_PORT) != SocketError.ok)
        return -5;

    // TCP echo listener on port 7.
    tcpListenFd = table.socket(SocketType.stream);
    if (tcpListenFd < 0 || table.bind(tcpListenFd, ANY_IP, ECHO_PORT) != SocketError.ok)
        return -6;
    if (table.listen(tcpListenFd, cast(int) table.LISTEN_BACKLOG_MAX) != SocketError.ok)
        return -7;
    return 0;
}

/// Gate-only frame sink for shard 1. It reports the frame as taken
/// and does not touch the netdev: the main pump owns the device
/// queue, and shard-1 bridge ops run on the shard-1 pump thread.
/// The stress verifies routed per-shard ownership through descriptor
/// bands and metadata ops, not wire bytes. [Ticket 493b573ae0]
private int glueFlush2(const ubyte* data, size_t len) @trusted
{
    return 1;
}

/// Registers a second POSIX shard for the two-shard SMP stress gate.
/// The table owns descriptor band [NDESCRIPTORS, 2*NDESCRIPTORS) and
/// its own IPv4 stack; the guest never feeds RX to it, the stress
/// only exercises routed operations against it. [Ticket 493b573ae0]
extern (C) int netkraft_guest_add_second_shard() @trusted
{
    Ipv4Config cfg;
    cfg.localIp = [10, 0, 2, 15];
    cfg.netmask = [255, 255, 255, 0];
    cfg.localMac = device.macAddress();
    cfg.mtu = device.mtu();
    cfg.txChecksumOffload = device.supportsChecksumOffload();
    cfg.txSegmentOffload = false;
    if (!stack2.init(cfg))
        return -1;
    if (!table2.configureShard(1, 2))
        return -2;
    if (!table2.link(&stack2, &udp2, &tcp2))
        return -3;
    if (!registerPosixShard!RuntimeLimits(1, &table2, &glueFlush2))
        return -4;
    return 0;
}

extern (C) int netkraft_guest_poll() @trusted
{
    device.pollRx();
    if (device.hasIoError())
        return -3;

    size_t len;
    ulong tsNs;
    bool hwCsumValid;
    ulong nowMs = clock.monotonicMs();
    version (UKALLOCPOOL)
        netkraft_lockstat_tick(nowMs);
    while (device.recvPacketChecked(rxBuffer[], len, tsNs, hwCsumValid))
    {
        immutable ulong pktMs = tsNs / 1_000_000;
        if (pktMs > nowMs)
            nowMs = pktMs;
        size_t txLen = table.ingest(rxBuffer[0 .. len], nowMs, txBuffer[], hwCsumValid);
        if (!stageOut(txLen))
            return -4;
    }

    // Drive the shim timer clock (retransmit, persist, keep-alive)
    // from the platform clock (plat/unikraft/clock.d). One call
    // handles the first due firing and its frame, so the loop
    // transmits every concurrent expiry intact and ends when the
    // next pass with the same stamp returns zero.
    while (table.tickTimers(nowMs, txBuffer[], len) > 0)
        if (!stageOut(len))
            return -4;

    serviceUdp(nowMs);
    serviceDdosCtrl(nowMs);
    serviceTcp(nowMs);
    if (device.txPending() > 0 && device.flushAllTx() == 0)
        return -4;
    if (hasPosixTxHold(0))
        flushPosixTxHold(0);
    return 0;
}

private bool stageOut(size_t txLen) @trusted
{
    if (txLen == 0)
        return true;
    return device.stageTxBatched(txBuffer[0 .. txLen], table.takeTxChecksumSeed());
}

/// Frame sink the posix_netsock bridge calls to emit one Ethernet
/// frame onto the netdev. Returns 1 when the shim staged the frame.
private int glueFlush(const ubyte* data, size_t len) @trusted
{
    // 1 means staged, not flushed: a full driver ring keeps the frame
    // staged for the pump. Returning 0 for a staged frame made the
    // bridge hold a duplicate and drop newer frames. [Ticket 8d296d1753]
    return device.stageAndKick(data[0 .. len], table.takeTxChecksumSeed()) ? 1 : 0;
}

/// Echo one datagram per poll to the sender. The UDP RX ring is four
/// deep, so a bounded drain is enough; the QEMU peer sends one at a
/// time and waits for the reply.
private void serviceUdp(ulong nowMs) @trusted
{
    if (udpEchoFd < 0)
        return;
    foreach (i; 0 .. 4)
    {
        if ((table.ready(udpEchoFd) & READY_READABLE) == 0)
            break;
        size_t n;
        ubyte[4] srcIp;
        ushort srcPort;
        if (table.recvFrom(udpEchoFd, echoBuffer[], n, srcIp, srcPort) != SocketError.ok || n == 0)
            break;
        size_t wrote, txLen;
        table.sendTo(udpEchoFd, srcIp, srcPort, echoBuffer[0 .. n], nowMs,
                txBuffer[], wrote, txLen);
        if (!stageOut(txLen))
            return;
    }
}

private void serviceDdosCtrl(ulong nowMs) @trusted
{
    if (ddosCtrlFd < 0 || (table.ready(ddosCtrlFd) & READY_READABLE) == 0)
        return;

    size_t n;
    ubyte[4] srcIp;
    ushort srcPort;
    if (table.recvFrom(ddosCtrlFd, echoBuffer[], n, srcIp,
            srcPort) != SocketError.ok || n < UDP_TOKEN_LEN + 2)
        return;

    if (echoBuffer[0] != UDP_TOKEN_VERSION)
        return;
    ushort keyId;
    uint tsSec;
    readU16BE(echoBuffer[2 .. 4], keyId);
    readU32BE(echoBuffer[4 .. 8], tsSec);
    if (keyId != DDOS_GATE_KEY_ID)
        return;
    immutable ulong macGot = readU64BE(echoBuffer[8 .. 16]);
    auto tup = FlowTuple.fromBytes(GUEST_LOCAL_IP, DDOS_CTRL_PORT, srcIp, srcPort, IPPROTO_UDP);
    immutable ulong macWant = computeUdpTokenMac(tup, echoBuffer[0],
            echoBuffer[1], keyId, tsSec, DDOS_GATE_KEY);
    if (!ctEq64(macGot, macWant))
        return;

    immutable ubyte cmd = echoBuffer[UDP_TOKEN_LEN];
    immutable ubyte arg = echoBuffer[UDP_TOKEN_LEN + 1];
    if (cmd == cast(ubyte) 'O')
    {
        ddosPolicy.setLoadLevel(arg);
        device.attachPolicy(&ddosPolicy);
    }
    else if (cmd == cast(ubyte) 'F')
    {
        ddosPolicy.setLoadLevel(0);
        device.attachPolicy(null);
    }
    else
        return;

    static immutable ubyte[2] okReply = [cast(ubyte) 'O', cast(ubyte) 'K'];
    size_t wrote, txLen;
    table.sendTo(ddosCtrlFd, srcIp, srcPort, okReply[], nowMs, txBuffer[], wrote, txLen);
    stageOut(txLen);
}

private void serviceTcp(ulong nowMs) @trusted
{
    // Admit every completed connection the listener backlog holds.
    if (tcpListenFd >= 0)
        while ((table.ready(tcpListenFd) & READY_READABLE) != 0)
        {
            int child;
            ubyte[4] peerIp;
            ushort peerPort;
            if (table.accept(tcpListenFd, child, peerIp, peerPort) != SocketError.ok)
                break;
            if (childCount < tcpChildren.length)
                tcpChildren[childCount++] = child;
        }

    size_t idx = 0;
    while (idx < childCount)
    {
        int fd = tcpChildren[idx];
        bool done = false;
        while ((table.ready(fd) & READY_READABLE) != 0)
        {
            size_t n;
            auto err = table.recv(fd, echoBuffer[], n);
            if (err == SocketError.ok && n > 0)
            {
                size_t wrote, txLen;
                table.send(fd, echoBuffer[0 .. n], nowMs, txBuffer[], wrote, txLen);
                if (!stageOut(txLen))
                    return;
                continue;
            }
            // A drained peer FIN (ok, n 0) or a latched close ends it.
            if (err == SocketError.ok || err == SocketError.closed
                    || err == SocketError.connRefused || err == SocketError.timeout)
                done = true;
            break;
        }
        if (done)
        {
            size_t txLen;
            table.close(fd, nowMs, txBuffer[], txLen);
            if (!stageOut(txLen))
                return;
            removeChild(idx);
            continue;
        }
        idx += 1;
    }
}

private void removeChild(size_t idx) @trusted
{
    foreach (j; idx .. childCount - 1)
        tcpChildren[j] = tcpChildren[j + 1];
    childCount -= 1;
}
