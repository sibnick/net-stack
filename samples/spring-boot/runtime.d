/// NetKraft pump for the Spring Boot (JVM-in-Unikraft) sample.
///
/// Registers shard 0's drain round with netkraft_posix_set_poll_hook so
/// JVM epoll_wait(2) downcalls drive RX/TX and readiness inline at
/// microsecond latency instead of waiting on a 1 ms sleep loop. Keeps a
/// 1 ms fallback entry (netkraft_spring_fallback_poll) serialized through
/// netkraft_posix_epoll_inline_poll for pre-Poller accept() and idle TCP
/// timers. Uses SocketTableT's wakeBits bitset so readiness delivery is
/// O(dirty) instead of scanning every descriptor slot per poll round.
module springnk.runtime;

import netkraft.meta.config : RuntimeLimits;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp.endpoint : TcpEndpointT;
import netkraft.net.udp.endpoint : UdpEndpointT;
import netkraft.net.ipv4.arp : buildArpRequest;
import netkraft.plat.unikraft.alloc : UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : bindUnikraftNetdev, NetdevShim, UkNetdevInfo, UkNetdevOps;
import netkraft.posix.socket;

@safe @nogc nothrow:

extern (C) int netkraft_posix_selftest();
extern (C) void netkraft_posix_wake(int fd, int evset, int evclr);

// Shard-0 shim lock (posix_netsock_abi.c: netkraft_posix_lock/unlock).
// Serializes the D core (table, RX/TX staging rings, virtqueue) against
// concurrent JVM socket syscalls so pump rounds and inline sends cannot
// double-submit or double-free TX netbufs. [Ticket d331cdc842]
extern (C) void netkraft_posix_lock();
extern (C) void netkraft_posix_unlock();
extern (C) int netkraft_posix_set_poll_hook(int shard, void function(int, void*) fn, void* ctx);
extern (C) void netkraft_posix_epoll_inline_poll();

private enum int WAKE_POLLIN = 0x141;
private enum int WAKE_POLLOUT = 0x304;
private enum int WAKE_POLLERR = 0x008;
private enum int WAKE_POLLHUP = 0x010;

private __gshared NetdevShim device;
private __gshared PlatformClock clock;
private __gshared Ipv4Stack stack;
private __gshared UdpEndpointT!RuntimeLimits udp;
private __gshared TcpEndpointT!RuntimeLimits tcp;
private __gshared SocketTableT!RuntimeLimits table;
private __gshared ubyte[2048] rxBuffer;
private __gshared ubyte[2048] txBuffer;

private immutable ubyte[4] GUEST_IP = [10, 0, 2, 15];
private immutable ubyte[4] NETMASK = [255, 255, 255, 0];

extern (C) int netkraft_spring_init() @trusted
{
    UkNetdevOps ops;
    if (!bindUnikraftNetdev(0, ops))
        return -1;
    clock = PlatformClock.createDefault();
    device.setDriver(ops, UkAllocator.createDefault(), clock);
    ushort nq = 1;
    if (ops.infoGetFn !is null)
    {
        UkNetdevInfo info;
        if (ops.infoGetFn(ops.devHandle, &info) >= 0)
        {
            ushort maxQ = info.maxRxQueues < info.maxTxQueues
                ? info.maxRxQueues : info.maxTxQueues;
            if (maxQ > 4)
                maxQ = 4;
            if (maxQ >= 1)
                nq = maxQ;
        }
    }
    if (!device.init(64, 64, nq, nq) || !device.start())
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
    if (!table.link(&stack, &udp, &tcp))
        return -4;

    registerPosixTable!RuntimeLimits(&table, &glueFlush);

    ubyte[4] gw = [10, 0, 2, 2];
    ubyte[4] guestIp = GUEST_IP;
    ubyte[6] mac = device.macAddress();
    size_t arpLen;
    if (buildArpRequest(guestIp, mac, gw, txBuffer[], arpLen))
        flush(arpLen);

    if (netkraft_posix_selftest() != 0)
        return -5;

    if (netkraft_posix_set_poll_hook(0, &nk_inline_poll, null) != 0)
        return -6;
    return 0;
}

private __gshared int[table.NDESCRIPTORS] published;
private __gshared ulong[table.NDESCRIPTORS] lastPulse;
private __gshared int[table.NDESCRIPTORS] dirtyFds;
private __gshared int[table.NDESCRIPTORS] dirtyLevel;
private __gshared int[table.NDESCRIPTORS] activeFds;
private __gshared int[table.NDESCRIPTORS] activePos;
private __gshared int activeCount;
private __gshared ulong lastRearmMs;
private __gshared ulong lastTimerMs;
private __gshared ulong lastPollNs;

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

extern (C) int netkraft_spring_poll() @trusted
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
    ulong nowNs = clock.monotonicNs();
    lastPollNs = nowNs;
    ulong nowMs = nowNs / 1_000_000;
    while (device.recvPacketChecked(rxBuffer[], len, tsNs, hwCsumValid))
    {
        immutable ulong pktMs = tsNs / 1_000_000;
        if (pktMs > nowMs)
            nowMs = pktMs;
        size_t txLen = table.ingest(rxBuffer[0 .. len], nowMs, txBuffer[], hwCsumValid);
        if (!stageOut(txLen))
            break;
    }

    if (nowMs != lastTimerMs)
    {
        lastTimerMs = nowMs;
        while (table.tickTimers(nowMs, txBuffer[], len) > 0)
        {
            if (!stageOut(len))
                break;
        }
    }

    if (device.txPending() > 0)
        device.flushAllTx();

    if (hasPosixTxHold(0))
        flushPosixTxHold(0);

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

    bool doRearm = (activeCount > 0 && nowMs - lastRearmMs >= 2);
    if (doRearm)
    {
        lastRearmMs = nowMs;
        for (int i = 0; i < activeCount; i++)
        {
            int fd = activeFds[i];
            int ev = wakeEvents(table.ready(fd));
            if (ev != published[fd] || (ev != 0 && nowMs - lastPulse[fd] >= 2))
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
    netkraft_spring_poll();
}

/// Fallback pump entry called from pump_main when idle or before Tomcat's
/// Poller enters epoll_wait. Routes through netkraft_posix_epoll_inline_poll
/// so nk_draining[0] serializes it with concurrent inline epoll polls.
extern (C) void netkraft_spring_fallback_poll() @trusted
{
    ulong nowNs = clock.monotonicNs();
    if (nowNs - lastPollNs >= 1_000_000)
        netkraft_posix_epoll_inline_poll();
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
    return device.stageAndKick(data[0 .. len], table.takeTxChecksumSeed()) ? 1 : 0;
}
