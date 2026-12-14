/// NetKraft pump for the nginx sample.
///
/// This mirrors the bring-up and poll cycle of tests/unikraft/guest.d
/// without the echo listeners: nginx owns the socket descriptors
/// through the posix_netsock AF_INET driver. The C entry points are
/// called from main.c: init once, then poll from the pump thread.
module nginxnk.runtime;

import netkraft.meta.config : RuntimeLimits;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.tcp.endpoint : TcpEndpointT;
import netkraft.net.udp.endpoint : UdpEndpointT;
import netkraft.plat.unikraft.alloc : UkAllocator;
import netkraft.plat.unikraft.clock : PlatformClock;
import netkraft.plat.unikraft.netdev : bindUnikraftNetdev, NetdevShim, UkNetdevOps;
import netkraft.posix.socket;

@safe @nogc nothrow:

// posix_netsock driver self-test (tests/unikraft/posix_selftest.c):
// drives the registered AF_INET driver through the real posix calls,
// including the ioctl(FIONBIO) path nginx uses for its listeners.
extern (C) int netkraft_posix_selftest();

// C glue wake helper (posix_netsock_abi.c): raises or clears posix
// readiness events on a socket file so a thread blocked in select(2)
// or poll(2) returns when the stack state changes. The bit values
// mirror UKFD_POLLIN, UKFD_POLLOUT, EPOLLERR, and EPOLLHUP from the
// Unikraft posix-fd and ukfile headers.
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

/// Static addressing for the VPC lens (netkraft-0.3.0-vs-linux
/// 20261214): target ENA interface 172.31.16.153/20 via 172.31.16.1.
private immutable ubyte[4] GUEST_IP = [172, 31, 16, 153];
private immutable ubyte[4] NETMASK = [255, 255, 240, 0];
private immutable ubyte[4] GATEWAY = [172, 31, 16, 1];

extern (C) int netkraft_nginx_init() @trusted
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
    cfg.gateway = GATEWAY;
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

    // Wire the posix_netsock AF_INET driver to this descriptor
    // table, so nginx socket calls reach netkraft and stack output
    // frames leave through the netdev.
    registerPosixTable!RuntimeLimits(&table, &glueFlush);

    // Exercise the registered driver before nginx starts. A failure
    // stops the boot.
    if (netkraft_posix_selftest() != 0)
        return -5;
    return 0;
}

/// Last readiness snapshot per descriptor, so the wake pass only
/// reports transitions.
private __gshared ubyte[table.NDESCRIPTORS] prevReady;

/// Test-build policy for the ENA io-error event (net-stack ticket
/// 57287a2053(b)): the fail-fast exit killed a healthy 74k-rps server
/// after ONE transient RX error at t+110s. Log once, keep serving;
/// TCP timers and retransmits recover any session the event touched.
private __gshared bool ioWarned;
private extern (C) int printf(const char*, ...);

extern (C) int netkraft_nginx_poll() @trusted
{
    device.pollRx();
    if (device.hasIoError() && !ioWarned)
    {
        ioWarned = true;
        printf("NETKRAFT WARN: device io-error latched; continuing (test policy)\n");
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

/// Deliver the CURRENT readiness level of every descriptor to the
/// posix files: set the bits the level holds, clear the bits it does
/// not. Publish transitions only, and a level-triggered consumer that
/// consumed the latch while no waiter existed never sees the data
/// again: core posix-socket files carry no poll hook of their own
/// (socket_file_ops has no .poll/POLLCTL), so for a POLLED driver the
/// pump's notifications are the only event source the core wait paths
/// can consult - select(2) cannot re-seed a level it never latched.
/// A missed edge with an unchanged level is then a permanent stall
/// (ticket 8a83b9795e). Assigning the level every pass is idempotent
/// (the core notifies only on newly raised bits) and self-healing.
private void deliverReadiness() @trusted
{
    for (int fd; fd < prevReady.length; fd++)
    {
        ubyte cur = table.ready(fd);
        prevReady[fd] = cur;

        int evset;
        int evclr;
        if (cur & READY_READABLE)
            evset |= WAKE_POLLIN;
        if (cur & READY_WRITABLE)
            evset |= WAKE_POLLOUT;
        if (cur & READY_ERROR)
            evset |= WAKE_POLLERR;
        if (!(cur & READY_READABLE))
            evclr |= WAKE_POLLIN;
        if (!(cur & READY_WRITABLE))
            evclr |= WAKE_POLLOUT;
        if (!(cur & READY_ERROR))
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

/// Frame sink the posix_netsock bridge calls to emit one Ethernet
/// frame onto the netdev. Returns 1 when the frame left the shim.
private int glueFlush(const ubyte* data, size_t len) @trusted
{
    return device.stageTxBatched(data[0 .. len], table.takeTxChecksumSeed())
        && device.flushAllTx() >= 1 ? 1 : 0;
}
