/// NetKraft pump for the Go httpbin (Go-in-Unikraft) sample.
///
/// Same bring-up and poll cycle as samples/nginx/runtime.d and
/// samples/spring-boot/runtime.d: drain the netdev RX ring into
/// SocketTable, tick the shim timer clock, flush output frames, and
/// push readiness transitions into the posix_netsock glue so threads
/// blocked in poll(2)/epoll(2) wake up.
///
/// The difference is who owns the descriptors: the guest Go server (a
/// static Linux ELF on the binary-compatibility layer) opens them
/// through raw socket syscalls, the syscall shim, and the AF_INET
/// driver that posix_netsock_abi.c registers on this table. Go's
/// netpoll parks its loop in epoll_wait(2), and the patched posix-poll
/// epoll runs the round registered below inline from that wait: this
/// sample has no pump thread [Ticket dc1f97d471]. The wake pulses
/// below are the only wake source in polled mode.
module gonk.runtime;

import netkraft.meta.config : RuntimeLimits, DeterminizationPolicy, defaultPolicy;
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
// before the Go server starts. A failure stops the boot.
extern (C) int netkraft_posix_selftest();

// C glue wake helper (posix_netsock_abi.c): raises or clears posix
// readiness events on a socket file. Go parks its netpoll and server
// goroutines' threads in epoll_wait(2); this is the only wake source
// in polled mode. Bit values mirror UKFD_POLLIN, UKFD_POLLOUT,
// EPOLLERR, and EPOLLHUP from the Unikraft posix-fd and ukfile
// headers.
extern (C) void netkraft_posix_wake(int fd, int evset, int evclr);

// Shard-0 shim lock (posix_netsock_abi.c: netkraft_posix_lock/unlock).
// The guest Go server is a core posix-layer client, so this app runs
// the LOCKED regime: no pump executor is bound, and every socket call
// enters the D core inline under this lock. The drain round below is
// the same D core entry - it drives the same SocketTable, the same RX
// staging rings and the same TX staging ring and virtqueue - so it
// holds the same lock. [Ticket d331cdc842]
extern (C) void netkraft_posix_lock();
extern (C) void netkraft_posix_unlock();

// Caller-inline poll hook registration (posix_netsock_abi.c): one
// drain round per pinned core, set once at bring-up. The patched
// posix-poll epoll (patches/core-epoll-inline-poll.patch) calls the
// registered round when a wait finds no ready events, and bounds each
// park to a 100 us slice while the hook is present.
// [Ticket aee47b1377, sample switch dc1f97d471]
extern (C) int netkraft_posix_set_poll_hook(int shard, void function(int, void*) fn, void* ctx);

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

extern (C) int netkraft_go_init() @trusted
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

    // QEMU user-netting (SLIRP) releases one TCP segment per peer
    // ACK: its tcp_output sends one segment per call and waits for
    // the ACK to send the next. Behind that relay the every-2-segments
    // rule never fires, so each multi-segment request waits out the
    // full delayed-ACK timeout on one segment boundary. Acknowledge
    // every data segment instead. [Ticket 09ca57b694]
    DeterminizationPolicy ackPol = defaultPolicy;
    ackPol.delackEveryNSegs = 1;
    if (!table.setPolicy(ackPol))
        return -7;

    // Wire the posix_netsock AF_INET driver to this descriptor table,
    // so the Go socket calls reach netkraft and stack output frames
    // leave through the netdev.
    registerPosixTable!RuntimeLimits(&table, &glueFlush);

    // QEMU user-netting (SLIRP) learns a guest's MAC only from frames
    // the guest sends. go-httpbin is a pure listener: without this
    // first frame, host-forwarded connections never reach the stack.
    // Ask who-has the gateway; SLIRP answers and caches our MAC.
    ubyte[4] gw = [10, 0, 2, 2];
    ubyte[4] guestIp = GUEST_IP;
    ubyte[6] mac = device.macAddress();
    size_t arpLen;
    if (buildArpRequest(guestIp, mac, gw, txBuffer[], arpLen))
        flush(arpLen);

    // Exercise the registered driver before the Go server starts.
    if (netkraft_posix_selftest() != 0)
        return -5;

    // Register shard 0's inline drain round: the guest's epoll_wait
    // downcalls then move the stack themselves [Ticket aee47b1377,
    // sample switch dc1f97d471].
    if (netkraft_posix_set_poll_hook(0, &nk_inline_poll, null) != 0)
        return -6;
    return 0;
}

/// Readiness bits currently latched on the socket files, per
/// descriptor. The wake pass makes the latch equal the fresh level
/// every round, so this is the published state, not a table cache.
/// Backport of the samples/nginx fix (ticket 8a83b9795e): publishing
/// transitions only strands waiters whose level fell and rose
/// between two pump rounds.
private __gshared int[table.NDESCRIPTORS] published;

/// Last publish stamp per descriptor, in platform ms. Drives the
/// 1 ms steady-readiness re-arm beat. [Ticket 8a83b9795e]
private __gshared ulong[table.NDESCRIPTORS] lastPulse;

/// Readiness snapshot the round fills under the shim lock and
/// publishes after dropping it. The drain round is its only user.
/// [Ticket d331cdc842]
private __gshared int[table.NDESCRIPTORS] levelSnap;

extern (C) int netkraft_go_poll() @trusted
{
    // TX backpressure is NOT an error (sync of the samples/nginx fix,
    // ticket 78729e6f79): a full staging ring (stageOut false) or a
    // driver ring that refuses the whole flush (flushAllTx 0) only ends
    // the round early. Frames already staged stay in the ring and go
    // out on a later round; the batch that did not fit is dropped and
    // TCP recovers. Negative codes stay reserved for real errors.
    // [Ticket e31f4141be]
    // The whole core round runs under shard 0's shim lock, exactly
    // like an inline socket call from the Go server: the table, both
    // staging rings and the driver queues have one owner at a time.
    // [Ticket d331cdc842]
    netkraft_posix_lock();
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
            break; // staging ring full: stop producing, flush what we have
    }

    // Drive the shim timer clock (retransmit, persist, keep-alive)
    // from the platform clock. One call handles the first due
    // firing, so loop until the same stamp reports no more work.
    while (table.tickTimers(nowMs, txBuffer[], len) > 0)
    {
        if (!stageOut(len))
            break; // same backpressure rule as the ingest loop
    }

    if (device.txPending() > 0)
        device.flushAllTx(); // a refused batch stays staged and retries

    if (hasPosixTxHold(0))
        flushPosixTxHold(0);

    // Snapshot every descriptor's readiness level while the lock is
    // held, then drop the lock and publish. A publish takes the
    // ukfile poll-queue proplock, and the shim lock order forbids a
    // proplock under nk_lock (ticket 1562c5c180), so the wake calls
    // must run outside the round. [Ticket d331cdc842]
    foreach (int fd; 0 .. levelSnap.length)
        levelSnap[fd] = wakeEvents(table.ready(fd));
    netkraft_posix_unlock();

    deliverReadiness(nowMs);
    return 0;
}

/// The inline drain round [Ticket aee47b1377]: the same round a pump
/// thread would run, driven instead by the thread that waits in
/// epoll_wait. Sample switch dc1f97d471.
extern (C) void nk_inline_poll(int shard, void* ctx)
{
    netkraft_go_poll();
}

/// Deliver the CURRENT readiness level of every descriptor to the
/// posix files as an absolute pulse: clear the stale latched bits,
/// then set the fresh ones. Publish on every change, and re-arm
/// steady readiness on a 1 ms beat, so a level that fell and rose
/// between two rounds still emits a set transition for edge and
/// latched waiters. The cooperative scheduler prevents waiters
/// observing the clear/set interleave. [Ticket 8a83b9795e]
/// The levels come from the round's locked snapshot, never from the
/// table here: this loop runs after the round dropped the shim lock,
/// so reading the table here would race Go's inline ops.
/// [Ticket d331cdc842]
private void deliverReadiness(ulong nowMs) @trusted
{
    for (int fd; fd < published.length; fd++)
    {
        int cur = levelSnap[fd];
        int prev = published[fd];
        bool changed = cur != prev;
        bool rearm = cur != 0 && nowMs - lastPulse[fd] >= 1;
        if (!changed && !rearm)
            continue;
        lastPulse[fd] = nowMs;
        published[fd] = cur;
        if (prev != 0)
            netkraft_posix_wake(fd, 0, prev);
        if (cur != 0)
            netkraft_posix_wake(fd, cur, 0);
    }
}

/// Maps the table ready bits to the ukfile event groups the wake
/// bridge takes.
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

/// Frame sink the posix_netsock bridge calls to emit one Ethernet
/// frame onto the netdev. Returns 1 when the shim staged the frame.
private int glueFlush(const ubyte* data, size_t len) @trusted
{
    // 1 means staged, not flushed: a full driver ring keeps the frame
    // staged for the pump. Returning 0 for a staged frame made the
    // bridge hold a duplicate and drop newer frames. [Ticket 8d296d1753]
    return device.stageAndKick(data[0 .. len], table.takeTxChecksumSeed()) ? 1 : 0;
}
