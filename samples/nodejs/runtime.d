/// NetKraft dual-stack (IPv4 + IPv6) pump for the Node.js benchmark sample.
///
/// Instantiated with AppLimits (ServeLimits = 2048 TCP descriptors when
/// built with -d-version=NETKRAFT_SERVE_LIMITS). Uses SocketTableT's
/// wakeBits bitset so readiness snapshotting and wake delivery are
/// O(dirty) instead of scanning all 2080 slots per poll round.
module nodejsnk.runtime;

import netkraft.meta.config : AppLimits;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.ipv4.arp : buildArpRequest;
import netkraft.net.ipv6.dispatch : Ipv6Config, Ipv6Stack;
import netkraft.net.ipv6.ndp : buildNdpNsFrame;
import netkraft.net.tcp.endpoint : TcpEndpointT;
import netkraft.net.udp.endpoint : UdpEndpointT;
import netkraft.plat.unikraft.alloc : UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : bindUnikraftNetdev, NetdevShim, UkNetdevOps;
import netkraft.posix.socket;

@safe @nogc nothrow:

extern (C) int netkraft_posix_selftest();
extern (C) void netkraft_posix_wake(int fd, int evset, int evclr);
extern (C) void netkraft_posix_lock();
extern (C) void netkraft_posix_unlock();
extern (C) int netkraft_posix_set_poll_hook(int shard, void function(int, void*) fn, void* ctx);

private enum int WAKE_POLLIN = 0x141;
private enum int WAKE_POLLOUT = 0x304;
private enum int WAKE_POLLERR = 0x008;
private enum int WAKE_POLLHUP = 0x010;

private __gshared NetdevShim device;
private __gshared PlatformClock clock;
private __gshared Ipv4Stack stack;
private __gshared Ipv6Stack stack6;
private __gshared UdpEndpointT!AppLimits udp;
private __gshared TcpEndpointT!AppLimits tcp;
private __gshared SocketTableT!AppLimits table;
private __gshared ubyte[2048] rxBuffer;
private __gshared ubyte[2048] txBuffer;

private immutable ubyte[4] GUEST_IP = [10, 0, 2, 15];
private immutable ubyte[4] NETMASK = [255, 255, 255, 0];
private immutable ubyte[16] GUEST_IP6 = [
    0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15
];
private immutable ubyte[16] GW_IP6 = [
    0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
];

extern (C) int netkraft_node_init() @trusted
{
    UkNetdevOps ops;
    if (!bindUnikraftNetdev(0, ops))
        return -1;
    clock = PlatformClock.createDefault();
    device.setDriver(ops, UkAllocator.createDefault(), clock);
    if (!device.init() || !device.start())
        return -2;

    Ipv4Config cfg;
    cfg.localIp = GUEST_IP;
    cfg.netmask = NETMASK;
    cfg.localMac = device.macAddress();
    cfg.mtu = device.mtu();
    cfg.txChecksumOffload = device.supportsChecksumOffload();
    cfg.txSegmentOffload = device.supportsSegmentOffload();
    if (!stack.init(cfg))
        return -3;

    Ipv6Config cfg6;
    cfg6.localIp = GUEST_IP6;
    cfg6.prefixLen = 64;
    cfg6.gateway = GW_IP6;
    cfg6.localMac = device.macAddress();
    cfg6.mtu = device.mtu();
    cfg6.skipDad = true;
    if (!stack6.init(cfg6, clock.monotonicMs()))
        return -7;

    if (!table.link(&stack, &udp, &tcp))
        return -4;
    if (!table.linkV6(&stack6))
        return -8;

    registerPosixTable!AppLimits(&table, &glueFlush);

    ubyte[4] gw = [10, 0, 2, 2];
    ubyte[4] guestIp = GUEST_IP;
    ubyte[6] mac = device.macAddress();
    size_t arpLen;
    if (buildArpRequest(guestIp, mac, gw, txBuffer[], arpLen))
        flush(arpLen);

    // Seed NDP entry for gateway (fd00::2) so passt's solicited NA transitions
    // it straight to REACHABLE, and emit proactive NS from both ULA (fd00::15)
    // and link-local (fe80::...) so passt learns both guest IPv6 addresses.
    ubyte[6] zeroMac;
    ubyte[6] dummyMac;
    bool needNs;
    ubyte[16] guestIp6 = GUEST_IP6;
    ubyte[16] gwIp6 = GW_IP6;
    stack6.ndp.resolveForTx(gwIp6, clock.monotonicMs(), dummyMac, needNs);
    size_t nsLen = buildNdpNsFrame(mac, guestIp6, gwIp6, false, false, zeroMac, txBuffer[]);
    if (nsLen > 0)
        flush(nsLen);
    ubyte[16] llIp6 = [
        0xFE, 0x80, 0, 0, 0, 0, 0, 0,
        cast(ubyte)(mac[0] ^ 0x02), mac[1], mac[2], 0xFF,
        0xFE, mac[3], mac[4], mac[5]
    ];
    size_t nsLlLen = buildNdpNsFrame(mac, llIp6, gwIp6, false, false, zeroMac, txBuffer[]);
    if (nsLlLen > 0)
        flush(nsLlLen);

    if (netkraft_posix_selftest() != 0)
        return -5;

    if (netkraft_posix_set_poll_hook(0, &nk_inline_poll, null) != 0)
        return -6;
    // Defer per-syscall endTxBatch() flushes: glueFlush flushes every
    // 16 frames, and netkraft_node_poll flushes any tail frames as soon
    // as libuv returns to epoll_wait.
    device.setDeferTxFlush(true);
    return 0;
}

private __gshared int[table.NDESCRIPTORS] published;
private __gshared ulong[table.NDESCRIPTORS] lastPulse;
private __gshared int[table.NDESCRIPTORS] dirtyFds;
private __gshared int[table.NDESCRIPTORS] dirtyLevel;
private __gshared int[table.NDESCRIPTORS] activeFds;
private __gshared int[table.NDESCRIPTORS] activePos; // 1-based index into activeFds, 0 = absent
private __gshared int activeCount;
private __gshared ulong lastRearmMs;

private void activeAdd(int fd) @trusted
{
    if (activePos[fd] == 0)
    {
        activeFds[activeCount] = fd;
        activeCount++;
        activePos[fd] = activeCount;
    }
}

private void activeRemove(int fd) @trusted
{
    int pos = activePos[fd];
    if (pos == 0)
        return;
    int idx = pos - 1;
    activeCount--;
    if (idx < activeCount)
    {
        int moved = activeFds[activeCount];
        activeFds[idx] = moved;
        activePos[moved] = pos;
    }
    activePos[fd] = 0;
}

extern (C) int netkraft_node_poll() @trusted
{
    netkraft_posix_lock();
    if (device.txPending() > 0)
        device.flushAllTx();
    device.pollRx();
    if (device.hasIoError())
    {
        netkraft_posix_unlock();
        return -5;
    }

    size_t len;
    ulong tsNs;
    bool hwCsumValid;
    ulong nowMs = clock.monotonicMs();
    while (device.recvPacketChecked(rxBuffer[], len, tsNs, hwCsumValid))
    {
        immutable ulong pktMs = tsNs / 1_000_000;
        if (pktMs > nowMs)
            nowMs = pktMs;
        size_t txLen = table.ingest(rxBuffer[0 .. len], nowMs, txBuffer[], hwCsumValid);
        if (!stageOut(txLen))
            break;
    }

    while (table.tickTimers(nowMs, txBuffer[], len) > 0)
    {
        if (!stageOut(len))
            break;
    }

    if (device.txPending() > 0)
        device.flushAllTx();

    if (hasPosixTxHold(0))
        flushPosixTxHold(0);

    // Collect only dirty descriptors (O(dirty) via wakeBits) instead of
    // scanning all 2080 ServeLimits slots on every poll round.
    int dirtyN = 0;
    if (table.anyWakeEvents())
    {
        size_t cursor = 0;
        for (;;)
        {
            int fd = table.nextWakeEvent(cursor);
            if (fd < 0)
                break;
            table.clearWakeEvent(fd);
            bool dipTx, dipRx;
            table.takeWakeDip(fd, dipTx, dipRx);
            dirtyFds[dirtyN] = fd;
            int ev = wakeEvents(table.ready(fd));
            if (dipTx || dipRx)
                ev |= 0x4000_0000;
            dirtyLevel[dirtyN] = ev;
            dirtyN++;
        }
    }

    // Periodic 10 ms re-arm only over active descriptors (not all 2080).
    bool doRearm = (activeCount > 0 && nowMs - lastRearmMs >= 10);
    if (doRearm)
    {
        lastRearmMs = nowMs;
        for (int i = 0; i < activeCount; i++)
        {
            int fd = activeFds[i];
            int ev = wakeEvents(table.ready(fd));
            if (ev != published[fd] || (ev != 0 && nowMs - lastPulse[fd] >= 10))
            {
                dirtyFds[dirtyN] = fd;
                dirtyLevel[dirtyN] = ev | 0x4000_0000;
                dirtyN++;
            }
        }
    }
    netkraft_posix_unlock();

    for (int i = 0; i < dirtyN; i++)
    {
        int fd = dirtyFds[i];
        int raw = dirtyLevel[i];
        bool force = (raw & 0x4000_0000) != 0;
        int cur = raw & ~0x4000_0000;
        int prev = published[fd];
        if (!force && cur == prev)
            continue;
        lastPulse[fd] = nowMs;
        published[fd] = cur;
        if (cur != 0)
            activeAdd(fd);
        else
            activeRemove(fd);
        if (prev != 0)
            netkraft_posix_wake(fd, 0, prev);
        if (cur != 0)
            netkraft_posix_wake(fd, cur, 0);
    }
    return 0;
}

extern (C) void nk_inline_poll(int shard, void* ctx)
{
    netkraft_node_poll();
}

private int wakeEvents(ubyte ready) @safe @nogc nothrow pure
{
    int ev;
    if (ready & READY_READABLE)
        ev |= WAKE_POLLIN;
    if (ready & READY_WRITABLE)
        ev |= WAKE_POLLOUT;
    if (ready & READY_ERROR)
        ev |= WAKE_POLLERR;
    return ev;
}

private bool stageOut(size_t txLen) @trusted
{
    if (txLen == 0)
        return true;
    return device.stageTxBatched(txBuffer[0 .. txLen], table.takeTxChecksumSeed());
}

private bool flush(size_t txLen) @trusted
{
    if (txLen == 0)
        return true;
    return device.stageTxBatched(txBuffer[0 .. txLen],
            table.takeTxChecksumSeed()) && device.flushAllTx() >= 1;
}

private int glueFlush(const ubyte* data, size_t len) @trusted
{
    if (!device.stageTxBatched(data[0 .. len], table.takeTxChecksumSeed()))
        return 0;
    if (device.txPending() >= 16)
        device.flushAllTx();
    return 1;
}
