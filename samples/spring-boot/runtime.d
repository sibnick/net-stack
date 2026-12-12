/// NetKraft pump for the Spring Boot (JVM-in-Unikraft) sample.
///
/// Same bring-up and poll cycle as samples/nginx/runtime.d: drain the
/// netdev RX ring into SocketTable, tick the shim timer clock, flush
/// output frames, and push readiness transitions into the posix_netsock
/// glue so threads blocked in poll(2)/epoll(2) wake up.
///
/// The difference is who owns the descriptors: the guest JVM (a Linux
/// ELF on the binary-compatibility layer) opens them through glibc
/// socket syscalls, the syscall shim, and the AF_INET driver that
/// posix_netsock_abi.c registers on this table.
module springnk.runtime;

import netkraft.meta.config : RuntimeLimits;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp.endpoint : TcpEndpointT;
import netkraft.net.udp.endpoint : UdpEndpointT;
import netkraft.net.ipv4.arp : buildArpRequest;
import netkraft.plat.unikraft.alloc : UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : bindUnikraftNetdev, NetdevShim, UkNetdevOps;
import netkraft.posix.socket;

@safe @nogc nothrow:

// posix_netsock driver self-test (tests/unikraft/posix_selftest.c):
// drives the registered AF_INET driver through the real posix calls
// before the JVM starts. A failure stops the boot.
extern (C) int netkraft_posix_selftest();

// C glue wake helper (posix_netsock_abi.c): raises or clears posix
// readiness events on a socket file. The JVM parks its connector and
// container threads in epoll_wait(2); this is the only wake source in
// polled mode. Bit values mirror UKFD_POLLIN, UKFD_POLLOUT, EPOLLERR,
// and EPOLLHUP from the Unikraft posix-fd and ukfile headers.
extern (C) void netkraft_posix_wake(int fd, int evset, int evclr);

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

/// Static address for the QEMU user-netting default network: the host
/// peer is 10.0.2.2 and the guest takes 10.0.2.15, the same values the
/// integration gate and the nginx sample use.
private immutable ubyte[4] GUEST_IP = [10, 0, 2, 15];
private immutable ubyte[4] NETMASK = [255, 255, 255, 0];

extern (C) int netkraft_spring_init() @trusted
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
    // Negotiate TX checksum offload once at bring-up from the cached
    // device features (ticket f68a61f8b4).
    cfg.txChecksumOffload = device.supportsChecksumOffload();
    cfg.txSegmentOffload = device.supportsSegmentOffload(); // ticket 81e97e63fb
    if (!stack.init(cfg))
        return -3;
    if (!table.link(&stack, &udp, &tcp))
        return -4;

    // Wire the posix_netsock AF_INET driver to this descriptor table,
    // so the JVM socket calls reach netkraft and stack output frames
    // leave through the netdev.
    registerPosixTable!RuntimeLimits(&table, &glueFlush);

    // QEMU user-netting (SLIRP) learns a guest's MAC only from frames
    // the guest sends. The JVM is a pure listener: without this first
    // frame, host-forwarded connections never reach the stack. Ask
    // who-has the gateway; SLIRP answers and caches our MAC.
    ubyte[4] gw = [10, 0, 2, 2];
    ubyte[4] guestIp = GUEST_IP;
    ubyte[6] mac = device.macAddress();
    size_t arpLen;
    if (buildArpRequest(guestIp, mac, gw, txBuffer[], arpLen))
        flush(arpLen);

    // Exercise the registered driver before the JVM starts.
    if (netkraft_posix_selftest() != 0)
        return -5;
    return 0;
}

/// Last readiness snapshot per descriptor, so the wake pass only
/// reports transitions.
private __gshared ubyte[table.NDESCRIPTORS] prevReady;

extern (C) int netkraft_spring_poll() @trusted
{
    device.pollRx();
    if (device.hasIoError())
        return -5;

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
            return -6;
    }

    // Drive the shim timer clock (retransmit, persist, keep-alive)
    // from the platform clock. One call handles the first due
    // firing, so loop until the same stamp reports no more work.
    while (table.tickTimers(nowMs, txBuffer[], len) > 0)
        if (!stageOut(len))
            return -7;

    if (device.txPending() > 0 && device.flushAllTx() == 0)
        return -6;

    deliverReadiness();
    return 0;
}

/// Deliver readiness changes to blocked waiters: for every descriptor
/// whose ready bits moved, set or clear the matching posix events so
/// epoll_wait(2) and poll(2) callers re-query the driver poll hook.
private void deliverReadiness() @trusted
{
    for (int fd; fd < prevReady.length; fd++)
    {
        ubyte cur = table.ready(fd);
        ubyte prev = prevReady[fd];
        if (cur == prev)
            continue;
        prevReady[fd] = cur;

        ubyte rising = cur & cast(ubyte)~prev;
        ubyte falling = prev & cast(ubyte)~cur;
        int evset;
        int evclr;
        if (rising & READY_READABLE)
            evset |= WAKE_POLLIN;
        if (rising & READY_WRITABLE)
            evset |= WAKE_POLLOUT;
        if (rising & READY_ERROR)
            evset |= WAKE_POLLERR;
        if (falling & READY_READABLE)
            evclr |= WAKE_POLLIN;
        if (falling & READY_WRITABLE)
            evclr |= WAKE_POLLOUT;
        if (falling & READY_ERROR)
            evclr |= WAKE_POLLERR;
        netkraft_posix_wake(fd, evset, evclr);
    }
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

/// Frame sink the posix_netsock bridge calls to emit one Ethernet
/// frame onto the netdev. Returns 1 when the frame left the shim.
private int glueFlush(const ubyte* data, size_t len) @trusted
{
    return device.stageTxBatched(data[0 .. len], table.takeTxChecksumSeed())
        && device.flushAllTx() >= 1 ? 1 : 0;
}
