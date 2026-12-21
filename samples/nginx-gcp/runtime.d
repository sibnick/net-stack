/// NetKraft bring-up and drain round for the nginx sample.
///
/// This mirrors the bring-up and poll cycle of tests/unikraft/guest.d
/// without the echo listeners: nginx owns the socket descriptors
/// through the posix_netsock AF_INET driver. The C entry points are
/// called from main.c: init once. The drain round runs inline from
/// the nginx event loop inside epoll_wait through the caller-inline
/// poll hook [Ticket aee47b1377]; no pump thread exists.
///
/// Regime: LOCKED. The nginx guest is a core posix-layer client, so
/// every socket call enters the NetKraft D core inline under shard
/// 0's shim lock (netkraft_posix_lock, taken by nk_shard_run /
/// nk_shard_run_io in posix_netsock_abi.c). The drain round below is
/// the same D core entry, so it holds the same lock for the whole
/// round [Ticket ddb1d0caf0, shape d331cdc842].
module nginxnk.runtime;

import netkraft.meta.config : AppLimits;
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

// Caller-inline poll hook registration (posix_netsock_abi.c)
// [Ticket aee47b1377]: one drain round per shard, called by a core
// posix-poll epoll (see patches/core-epoll-inline-poll.patch) from
// its wait path when no ready events are pending.
extern (C) int netkraft_posix_set_poll_hook(int shard, void function(int, void*) fn, void* ctx);

// Shard-0 shim lock (posix_netsock_abi.c: netkraft_posix_lock/unlock).
// See the regime note in the header: the round below and the guest's
// inline ops share one SocketTable, both staging rings, and one
// driver TX queue, so they take turns under this lock.
// [Ticket ddb1d0caf0]
extern (C) void netkraft_posix_lock();
extern (C) void netkraft_posix_unlock();

private __gshared NetdevShim device;
private __gshared PlatformClock clock;
private __gshared Ipv4Stack stack;
private __gshared UdpEndpointT!AppLimits udp;
private __gshared TcpEndpointT!AppLimits tcp;
private __gshared SocketTableT!AppLimits table;
private __gshared ubyte[2048] rxBuffer;
private __gshared ubyte[2048] txBuffer;

/// GCP runner defaults. Keep these values in sync with
/// scripts/gcp_run_nginx_netkraft.sh. The fabric does not answer ARP
/// for instance addresses, so the peer and gateway use the encoded
/// gateway MAC: 42:01 followed by the gateway IPv4 bytes.
private immutable ubyte[4] GUEST_IP = [10, 150, 0, 10];
private immutable ubyte[4] NETMASK = [255, 255, 240, 0];
private immutable ubyte[4] GATEWAY = [10, 150, 0, 1];
private immutable ubyte[4] PEER_IP = [10, 150, 0, 11];

extern (C) int netkraft_nginx_init() @trusted
{
    UkNetdevOps ops;
    if (!bindUnikraftNetdev(0, ops))
        return -1;
    clock = PlatformClock.createDefault();
    device.setDriver(ops, UkAllocator.createDefault(), clock);
    // gVNIC requires the device-reported ring size. Zero selects the
    // driver default instead of NetKraft's 64-descriptor default.
    if (!device.init(0, 0) || !device.start())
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

    // GCP routes guest-to-guest frames through its virtual gateway.
    // Seed static entries instead of waiting for unanswered ARP requests.
    ubyte[6] gwMac = [
        0x42, 0x01, GATEWAY[0], GATEWAY[1], GATEWAY[2], GATEWAY[3]
    ];
    ulong nowMs = clock.monotonicMs();
    stack.arp.update(GATEWAY, gwMac, nowMs);
    stack.arp.update(PEER_IP, gwMac, nowMs);

    if (!table.link(&stack, &udp, &tcp))
        return -4;

    // Wire the posix_netsock AF_INET driver to this descriptor
    // table, so nginx socket calls reach netkraft and stack output
    // frames leave through the netdev.
    registerPosixTable!AppLimits(&table, &glueFlush);

    // Exercise the registered driver before nginx starts. A failure
    // stops the boot.
    if (netkraft_posix_selftest() != 0)
        return -5;

    // Register shard 0's inline drain round [Ticket aee47b1377].
    // From here the nginx event loop moves the stack itself inside
    // epoll_wait; main.c starts no pump thread.
    if (netkraft_posix_set_poll_hook(0, &nk_inline_poll, null) != 0)
        return -6;
    return 0;
}

/// The inline drain round [Ticket aee47b1377]: one pump round for the
/// calling thread's shard, run by the nginx event-loop thread from
/// the epoll wait path. The shard and ctx arguments match the shim's
/// hook type; this sample registers one shard and needs no context.
/// A round error is the same fatal device fault the old pump thread
/// reported; report it once, the stack cannot recover from it. The
/// report needs the C printer and the shared flag, so this function
/// runs in its own @trusted section and the file returns to
/// @safe @nogc nothrow right after it.
@trusted:

private __gshared bool inlinePollReported;

extern (C) void nk_inline_poll(int shard, void* ctx)
{
    import core.stdc.stdio : printf;

    if (netkraft_nginx_poll() < 0 && !inlinePollReported)
    {
        inlinePollReported = true;
        printf("netkraft-nginx: inline poll error: netdev or stack fault\n");
    }
}

@safe @nogc nothrow:

/// Readiness bits currently latched on the socket files, per
/// descriptor. The wake pass makes the latch equal the fresh level
/// every round, so this is the published state, not a table cache.
private __gshared int[table.NDESCRIPTORS] published;

/// Last publish stamp per descriptor, in platform ms. Drives the
/// 1 ms steady-readiness re-arm beat. [Ticket c2bcedcfb0]
private __gshared ulong[table.NDESCRIPTORS] lastPulse;

/// Readiness snapshot the round fills under the shim lock and
/// publishes after dropping it. The drain round is its only user.
/// [Ticket ddb1d0caf0]
private __gshared int[table.NDESCRIPTORS] levelSnap;

// Counters-only tail diagnostic. Enable with NETKRAFT_DIAG=1 at build
// time. No per-event serial output is emitted by this diagnostic.
version (NETKRAFT_DIAG)
{
    private __gshared ulong diagRounds, diagRx, diagTicks, diagFlush, diagFlushZero;
    private __gshared ulong diagStageFail, diagIoError, diagWinStart;
    private __gshared ulong diagLastRound, diagRoundGapMax, diagTxPendMax;
    private __gshared ulong diagDwellN, diagDwellMax, diagD50, diagD100, diagD200, diagDclose;
    private __gshared ulong[table.NDESCRIPTORS] diagIn;

    private void diagWindow(ulong nowMs) @trusted
    {
        import core.stdc.stdio : printf;

        if (diagWinStart == 0)
        {
            diagWinStart = nowMs;
            return;
        }
        if (nowMs < diagWinStart || nowMs - diagWinStart < 2000)
            return;
        printf("NETKRAFT DIAG t=%lu rounds=%lu rx=%lu tick=%lu flush=%lu fzero=%lu stage=%lu ioerr=%lu gapmax=%lu tpendmax=%lu dwell=%lu d50=%lu d100=%lu d200=%lu dmax=%lu dclose=%lu\n",
                nowMs, diagRounds, diagRx, diagTicks, diagFlush,
                diagFlushZero, diagStageFail, diagIoError, diagRoundGapMax,
                diagTxPendMax, diagDwellN, diagD50, diagD100, diagD200, diagDwellMax, diagDclose);
        diagRounds = 0;
        diagRx = 0;
        diagTicks = 0;
        diagFlush = 0;
        diagFlushZero = 0;
        diagStageFail = 0;
        diagIoError = 0;
        diagRoundGapMax = 0;
        diagTxPendMax = 0;
        diagDwellN = 0;
        diagDwellMax = 0;
        diagD50 = 0;
        diagD100 = 0;
        diagD200 = 0;
        diagDclose = 0;
        diagWinStart = nowMs;
    }
}

extern (C) int netkraft_nginx_poll() @trusted
{
    // Nonzero when this round moved something: received, timed,
    // flushed, or pulsed a wake. The pump loop skips its idle wait on
    // a busy round so request round-trips are not floored at the
    // poll interval. [Ticket c2bcedcfb0]
    //
    // TX backpressure is NOT an error: a full staging ring (stageOut
    // false) or a driver ring that refuses the whole flush (flushAllTx
    // 0) only ends the round early. Frames already staged stay in the
    // ring and go out on a later round; the batch that did not fit is
    // dropped and TCP recovers. A simultaneous-connect burst (256
    // SYN-ACKs in one round on the vhost lens) makes both refusals
    // routine under load, and treating them as fatal killed the pump
    // via errx() and took the whole cell with it. [Ticket 78729e6f79]
    // The whole core round runs under shard 0's shim lock, exactly
    // like an inline socket call from nginx: the table, both staging
    // rings and the driver queues have one owner at a time.
    // [Ticket ddb1d0caf0]
    int work = 0;
    version (NETKRAFT_DIAG)
    {
        diagRounds++;
        immutable ulong diagEntryMs = clock.monotonicMs();
        if (diagLastRound != 0 && diagEntryMs > diagLastRound)
        {
            immutable ulong gap = diagEntryMs - diagLastRound;
            if (gap > diagRoundGapMax)
                diagRoundGapMax = gap;
        }
        diagLastRound = diagEntryMs;
    }
    netkraft_posix_lock();

    device.pollRx();
    if (device.hasIoError())
    {
        version (NETKRAFT_DIAG)
            diagIoError++;
        netkraft_posix_unlock();
        return -5;
    }

    size_t len;
    ulong tsNs;
    bool hwCsumValid;
    ulong nowMs = clock.monotonicMs();
    while (device.recvPacketChecked(rxBuffer[], len, tsNs, hwCsumValid))
    {
        work = 1;
        version (NETKRAFT_DIAG)
            diagRx++;
        immutable ulong pktMs = tsNs / 1_000_000;
        if (pktMs > nowMs)
            nowMs = pktMs;
        size_t txLen = table.ingest(rxBuffer[0 .. len], nowMs, txBuffer[], hwCsumValid);
        if (!stageOut(txLen))
        {
            version (NETKRAFT_DIAG)
                diagStageFail++;
            break; // staging ring full: stop producing, flush what we have
        }
    }

    // Drive the shim timer clock (retransmit, persist, keep-alive)
    // from the platform clock. One call handles the first due
    // firing, so loop until the same stamp reports no more work.
    while (table.tickTimers(nowMs, txBuffer[], len) > 0)
    {
        work = 1;
        version (NETKRAFT_DIAG)
            diagTicks++;
        if (!stageOut(len))
        {
            version (NETKRAFT_DIAG)
                diagStageFail++;
            break; // same backpressure rule as the ingest loop
        }
    }

    if (device.txPending() > 0)
    {
        work = 1;
        version (NETKRAFT_DIAG)
        {
            diagFlush++;
            immutable ulong pend = device.txPending();
            if (pend > diagTxPendMax)
                diagTxPendMax = pend;
            if (device.flushAllTx() == 0)
                diagFlushZero++;
        }
        else
            device.flushAllTx(); // a refused batch stays staged and retries
    }

    if (hasPosixTxHold(0))
    {
        work = 1;
        flushPosixTxHold(0);
    }

    // Snapshot every descriptor's readiness level while the lock is
    // held, then drop the lock and publish. A publish takes the
    // ukfile poll-queue proplock, and the shim lock order forbids a
    // proplock under nk_lock (ticket 1562c5c180), so the wake calls
    // must run outside the round. [Ticket ddb1d0caf0]
    foreach (int fd; 0 .. levelSnap.length)
        levelSnap[fd] = wakeEvents(table.ready(fd));
    netkraft_posix_unlock();

    if (deliverReadiness(nowMs))
        work = 1;
    version (NETKRAFT_DIAG)
        diagWindow(nowMs);
    return work;
}

/// Deliver the current readiness level to blocked waiters. The pass
/// publishes the level as an absolute value: it clears the stale
/// latched bits first, then sets the fresh ones. The clear-then-set
/// pulse keeps edge-triggered waiters armed even when readiness fell
/// and rose again between two rounds, which a transitions-only pass
/// never sees. The cooperative pump and nginx thread never interleave
/// inside one call, so no waiter can observe the in-between state.
/// [Ticket c2bcedcfb0]
private bool deliverReadiness(ulong nowMs) @trusted
{
    bool pulsed = false;
    // The levels come from the round's locked snapshot, never from
    // the table here: this pass runs after the round dropped the
    // shim lock, so reading the table here would race nginx's inline
    // ops. [Ticket ddb1d0caf0]
    for (int fd; fd < published.length; fd++)
    {
        int cur = levelSnap[fd];
        int prev = published[fd];
        version (NETKRAFT_DIAG)
        {
            bool nowIn = (cur & WAKE_POLLIN) != 0;
            bool wasIn = (prev & WAKE_POLLIN) != 0;
            if (!table.isOpen(fd) && diagIn[fd] != 0)
            {
                diagIn[fd] = 0;
                diagDclose++;
            }
            else if (nowIn && !wasIn)
                diagIn[fd] = nowMs;
            else if (!nowIn && wasIn && diagIn[fd] != 0)
            {
                immutable ulong dwell = nowMs - diagIn[fd];
                diagIn[fd] = 0;
                if (dwell >= 50)
                {
                    if (!table.isOpen(fd))
                        diagDclose++;
                    else
                    {
                        diagDwellN++;
                        if (dwell >= 200)
                            diagD200++;
                        else if (dwell >= 100)
                            diagD100++;
                        else
                            diagD50++;
                    }
                }
                if (dwell > diagDwellMax)
                    diagDwellMax = dwell;
            }
        }
        // Publish on any change, and re-arm steady readiness on a
        // 1 ms beat. The beat covers readiness that fell and rose
        // between two rounds: no transition shows in the cache, but
        // an edge-triggered waiter that slept since the last publish
        // must still be re-armed. The beat bounds the extra wakes per
        // descriptor to one per millisecond, so steady high-concurrency
        // rounds do not multiply wakeups. [Ticket c2bcedcfb0]
        bool changed = cur != prev;
        bool rearm = cur != 0 && nowMs - lastPulse[fd] >= 1;
        if (!changed && !rearm)
            continue;
        pulsed = true;
        lastPulse[fd] = nowMs;
        published[fd] = cur;
        if (prev != 0)
            netkraft_posix_wake(fd, 0, prev);
        if (cur != 0)
            netkraft_posix_wake(fd, cur, 0);
    }
    return pulsed;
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

/// Frame sink the posix_netsock bridge calls to emit one Ethernet
/// frame onto the netdev. Returns 1 when the shim staged the frame.
private int glueFlush(const ubyte* data, size_t len) @trusted
{
    // 1 means staged, not flushed: a full driver ring keeps the frame
    // staged for the pump. Returning 0 for a staged frame made the
    // bridge hold a duplicate and drop newer frames. [Ticket 8d296d1753]
    version (NETKRAFT_DIAG)
    {
        bool staged = device.stageAndKick(data[0 .. len], table.takeTxChecksumSeed());
        if (!staged)
            diagStageFail++;
        return staged ? 1 : 0;
    }
    else
        return device.stageAndKick(data[0 .. len], table.takeTxChecksumSeed()) ? 1 : 0;
}
