/// Multi-shard Linux host runtime exporting all 26 FFM v5 ABI slots.
///
/// Allocates SocketShardT!ServeLimits[1..16] and backend queues once at
/// startup via mmap (+ MADV_HUGEPAGE hint) to avoid static .bss bloat while
/// keeping zero heap allocation on the packet hot path.
///
/// Implements the C lifecycle API declared in src/netkraft/plat/host/host_abi.h:
///   - netkraft_host_init
///   - netkraft_host_init_from_env
///   - netkraft_host_shutdown
module netkraft.plat.host.shard_runtime;

import core.atomic : MemoryOrder, atomicFence, atomicLoad, atomicStore, cas;
import core.stdc.errno : errno, EAGAIN, EINTR, EWOULDBLOCK;
import core.stdc.stdio : fprintf, stderr;
import core.stdc.stdlib : getenv;
import core.stdc.string : strlen;
import core.sys.posix.fcntl : O_CLOEXEC, O_CREAT, O_RDWR, O_TRUNC, open;
import core.sys.posix.poll : poll, pollfd, POLLIN;
import core.sys.posix.time : nanosleep, timespec;
import core.sys.posix.unistd : close, ftruncate, getpid, read, unlink, write;
import netkraft.ffm.abi : FfmAbiTable, FfmShardOpsT, NK_FFM_MAGIC,
    NK_FFM_V6_SIZE, NK_FFM_VERSION_6, beToIpv4, ipv4ToBe;
import netkraft.ffm.registry : netkraft_ffm_get_abi, netkraft_ffm_publish_env,
    netkraft_ffm_register, netkraft_ffm_unregister;
import netkraft.meta.config : CongestionAlgo, ScaleLimits, ServeLimits, SocketLimits;
import netkraft.net.flow_steer : FlowSteerConfig, MAX_FLOW_SHARDS;
import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.net.ipv6.dispatch : Ipv6Config;
import netkraft.net.ipv6.route : isZeroIp6;
import netkraft.plat.host.af_xdp : AfXdpConfig, AfXdpQueue, XdpStatistics,
    MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED, PROT_READ, PROT_WRITE;
import netkraft.plat.host.device : NetDevice, openLoopback, openRawDevice, openTapDevice;
import netkraft.plat.host.fd_queue : FdQueue;
import netkraft.plat.host.netlink_sync : NetlinkEvent, NetlinkSync, NetlinkSyncBus;
import netkraft.plat.host.pcap_tap : PCAP_DEFAULT_MAX_BYTES, PCAP_DEFAULT_SNAPLEN, PcapTap;
import netkraft.plat.host.time : monotonicNs;
import netkraft.plat.host.xdp_steer : DEFAULT_XDP_BPF_OBJ, HostIfInfo,
    XdpAttachBackend, XdpSteer, discoverHostIf;
import netkraft.posix.shard : ArpPropagationBus, NdpPropagationBus, SocketShardT;
import netkraft.posix.socket : TcpState;

@safe @nogc nothrow:

/// Host ABI version matching host_abi.h.
enum uint NK_HOST_ABI_VERSION = 2u;
enum size_t NK_HOST_CONFIG_V1_SIZE = 64;
enum uint NK_HOST_DEFAULT_RING_BYTES = 64u * 1024u;
enum uint NK_HOST_MIN_RING_BYTES = 4u * 1024u;
enum uint NK_HOST_MAX_RING_BYTES = 4u * 1024u * 1024u;

/// Upper bound for NETKRAFT_CONNECT_TIMEOUT_MS in milliseconds (ticket
/// d54f7295cf): one day. A larger value is a typo, so the runtime keeps
/// the pinned model default of 75 s instead.
enum uint NK_CONNECT_TIMEOUT_MAX_MS = 86_400_000;
enum ulong NK_HOST_FLAG_ENABLE_IPV6 = 1UL << 0;

/// Runtime stats flag bits matching host_abi.h.
enum uint NK_HOST_STATS_FLAG_IPV6 = 1u << 0;
enum uint NK_HOST_STATS_FLAG_XDP_STEER_ATTACHED = 1u << 1;
enum uint NK_HOST_STATS_FLAG_XDP_STEER_NETLINK = 1u << 2;
enum uint NK_HOST_STATS_FLAG_XDP_STEER_ARM_FAILED = 1u << 3;

/// Backend selector matching enum netkraft_host_backend in host_abi.h.
enum uint NK_HOST_BACKEND_LOOPBACK = 0u;
enum uint NK_HOST_BACKEND_TAP = 1u;
enum uint NK_HOST_BACKEND_RAW = 2u;
enum uint NK_HOST_BACKEND_AF_XDP = 3u;

/// Maximum shards supported by HostShardRuntime.
enum ushort HOST_MAX_SHARDS = MAX_FLOW_SHARDS;

/// Per-shard limits profile (16,384 TCP slots, 4096 backlog, external mmap rings).
alias HostShardLimits = ScaleLimits;
alias HostShard = SocketShardT!HostShardLimits;
alias HostFfmOps = FfmShardOpsT!HostShardLimits;

/// Binary-compatible D mirror of struct netkraft_host_config in host_abi.h.
extern (C) struct NetkraftHostConfig
{
    uint struct_size;
    uint backend;
    const(char)* dev_name;
    uint ip_be;
    uint netmask_be;
    uint gw_be;
    ubyte[6] mac;
    ubyte has_mac;
    ubyte reserved;
    ushort queues;
    uint spin_us;
    const(ushort)* ports;
    uint port_count;
    uint ring_bytes;
    uint max_tcp_per_shard;
    ulong flags;
}

/// Runtime telemetry ABI constants matching host_abi.h.
enum ulong NK_HOST_STATS_MAGIC = 0x4E4B535441543031UL;
enum uint NK_HOST_STATS_VERSION = 1u;
enum size_t NK_HOST_STATS_MAX_SHARDS = 16;

extern (C) struct NetkraftShardStats
{
    ulong rx_frames;
    ulong tx_frames;
    ulong rx_missteered;
    ulong timer_firings;
    ulong wake_events;
    uint active_tcp;
    uint active_udp;
    uint time_wait;
    uint rx_pending;
    uint tx_pending;
    uint free_umem_frames;
    uint zero_copy;
    uint tx_csum_offload;
    uint xdp_tx_invalid_descs;
    uint xdp_rx_ring_full;
}

extern (C) struct NetkraftHostStats
{
    ulong magic;
    uint version_;
    uint struct_size;
    ulong seq;
    ulong pid;
    ulong uptime_ms;
    uint backend;
    uint active_shards;
    uint ring_bytes;
    uint mtu;
    uint cc_algo;
    uint flags;
    NetkraftShardStats[NK_HOST_STATS_MAX_SHARDS] shards;
}

static assert(NetkraftShardStats.sizeof == 80);
static assert(NetkraftHostStats.sizeof == 64 + 16 * 80);

static assert(NetkraftHostConfig.sizeof == 80);
static assert(NetkraftHostConfig.dev_name.offsetof == 8);
static assert(NetkraftHostConfig.ip_be.offsetof == 16);
static assert(NetkraftHostConfig.mac.offsetof == 28);
static assert(NetkraftHostConfig.queues.offsetof == 36);
static assert(NetkraftHostConfig.spin_us.offsetof == 40);
static assert(NetkraftHostConfig.ports.offsetof == 48);
static assert(NetkraftHostConfig.port_count.offsetof == 56);
static assert(NetkraftHostConfig.ring_bytes.offsetof == 60);
static assert(NetkraftHostConfig.max_tcp_per_shard.offsetof == 64);
static assert(NetkraftHostConfig.flags.offsetof == 72);

private enum int MADV_HUGEPAGE = 14;
private enum int EFD_NONBLOCK = 0x800;
private enum int EFD_CLOEXEC = 0x80000;
private enum size_t PAGE_SIZE = 4096;
private enum void* MAP_FAILED = cast(void*)-1;

private extern (C) @nogc nothrow
{
    void* mmap(void* addr, size_t length, int prot, int flags, int fd, long offset);
    int munmap(void* addr, size_t length);
    int madvise(void* addr, size_t length, int advice);
    int eventfd(uint initval, int flags);
    int sched_yield();
}

private size_t roundUpPage(size_t n) pure
{
    return (n + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
}

private void* allocArena(size_t bytes, out size_t mappedBytes, bool tryHugepage) @trusted
{
    mappedBytes = 0;
    if (bytes == 0)
        return null;
    immutable size_t rounded = roundUpPage(bytes);
    void* p = mmap(null, rounded, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return null;
    if (tryHugepage)
        madvise(p, rounded, MADV_HUGEPAGE);
    mappedBytes = rounded;
    return p;
}

private void freeArena(void* p, ref size_t mappedBytes) @trusted
{
    if (p !is null && mappedBytes > 0)
        munmap(p, mappedBytes);
    mappedBytes = 0;
}

private uint atomicExchangeU32(ref shared uint target, uint newVal) @trusted
{
    uint cur = atomicLoad!(MemoryOrder.acq)(target);
    while (!cas(&target, cur, newVal))
        cur = atomicLoad!(MemoryOrder.acq)(target);
    return cur;
}

// ---------------------------------------------------------------------------
// Module runtime instance (zero static shard array bloat)
// ---------------------------------------------------------------------------

private struct HostShardState
{
    HostShard* shards;
    size_t shardsBytes;

    ubyte*[HOST_MAX_SHARDS] txArenas;
    size_t[HOST_MAX_SHARDS] txArenaBytes;
    ubyte*[HOST_MAX_SHARDS] rxArenas;
    size_t[HOST_MAX_SHARDS] rxArenaBytes;
    size_t activeRingBytes;

    AfXdpQueue* xdpQueues;
    size_t xdpQueuesBytes;

    FdQueue* fdQueues;
    size_t fdQueuesBytes;

    NetDevice[HOST_MAX_SHARDS] fdDevs;
    XdpSteer steer;
    ArpPropagationBus arpBus;
    NdpPropagationBus ndpBus;
    NetlinkSync netlinkSync;
    NetlinkSyncBus netlinkBus;
    bool netlinkActive;
    shared ulong nextNetlinkPollNs;
    bool ipv6Active;
    ubyte[16] localIp6;
    ubyte prefixLen6;
    ubyte[16] gw6;
    uint activeMtu;
    uint activeCcAlgo;
    uint activeFlags;
    int statsFd = -1;
    NetkraftHostStats* statsMap;
    size_t statsMapBytes;
    char[256] statsPath;
    size_t statsPathLen;
    shared ulong nextStatsPubNs;
    shared ulong statsSeq;
    PcapTap pcap;
    bool pcapActive;

    int[HOST_MAX_SHARDS] wakeFds = -1;
    shared uint[HOST_MAX_SHARDS] wakeFlags;
    shared uint[HOST_MAX_SHARDS] sleepingFlags;

    int[HOST_MAX_SHARDS] listenFds = -1;
    shared uint shardsReady;

    ulong startNs;
    uint localIpBe;
    uint spinUs;
    ushort activeShards;
    uint backend;
    bool running;
}

private __gshared HostShardState g_rt;

private struct RxCtx
{
    int shard;
    ulong nowMs;
}

private ulong rtClockMs() @trusted
{
    return (monotonicNs() - g_rt.startNs) / 1_000_000UL;
}

private ulong rtClockUs() @trusted
{
    return (monotonicNs() - g_rt.startNs) / 1_000UL;
}

private int shardOfFd(int fd) @trusted
{
    if (fd < 0)
        return -1;
    immutable int s = fd / HostFfmOps.FD_STRIDE;
    return (s >= 0 && s < cast(int) g_rt.activeShards) ? s : -1;
}

private bool rxDirectXdpSink(void* ctx, const(ubyte)[] frame, ulong tsNs, bool hwCsumValid) @trusted @nogc nothrow
{
    auto rx = cast(RxCtx*) ctx;
    immutable int s = rx.shard;
    if (g_rt.pcapActive)
        g_rt.pcap.capture(frame, tsNs);
    immutable ulong pktMs = tsNs >= g_rt.startNs ? (tsNs - g_rt.startNs) / 1_000_000UL : rx.nowMs;
    if (pktMs > rx.nowMs)
        rx.nowMs = pktMs;
    immutable size_t txLen = g_rt.shards[s].ingest(frame, rx.nowMs,
            g_rt.shards[s].txBuf[], hwCsumValid);
    if (txLen > 0 && !g_rt.shards[s].stageTxOrHold(g_rt.xdpQueues[s], txLen))
        return false;
    return true;
}

private void txPcapTap(void* ctx, const(ubyte)[] frame) @trusted @nogc nothrow
{
    if (g_rt.pcapActive)
        g_rt.pcap.capture(frame, monotonicNs());
}

private bool rxDirectFdSink(void* ctx, const(ubyte)[] frame, ulong tsNs, bool hwCsumValid) @trusted @nogc nothrow
{
    auto rx = cast(RxCtx*) ctx;
    immutable int s = rx.shard;
    if (g_rt.pcapActive)
        g_rt.pcap.capture(frame, tsNs);
    immutable ulong pktMs = tsNs >= g_rt.startNs ? (tsNs - g_rt.startNs) / 1_000_000UL : rx.nowMs;
    if (pktMs > rx.nowMs)
        rx.nowMs = pktMs;
    immutable size_t txLen = g_rt.shards[s].ingest(frame, rx.nowMs,
            g_rt.shards[s].txBuf[], hwCsumValid);
    if (txLen > 0 && !g_rt.shards[s].stageTxOrHold(g_rt.fdQueues[s], txLen))
        return false;
    return true;
}

private int rxFdOfShard(int s) @trusted
{
    if (g_rt.backend == NK_HOST_BACKEND_AF_XDP)
        return g_rt.xdpQueues !is null ? g_rt.xdpQueues[s].xskFd() : -1;
    return g_rt.fdQueues !is null ? g_rt.fdQueues[s].rxFd() : -1;
}

private void drainEventFd(int fd) @trusted
{
    if (fd < 0)
        return;
    ulong val;
    while (read(fd, &val, ulong.sizeof) > 0)
    {
        // Drain all queued wake counts.
    }
}

// ---------------------------------------------------------------------------
// 26 FFM v5 ABI callbacks
// ---------------------------------------------------------------------------

private extern (C) @trusted @nogc nothrow
{
    long host_ffm_ping(long a, long b)
    {
        return a + b;
    }

    long host_ffm_sum_bytes(const(ubyte)* data, size_t len)
    {
        if (data is null && len > 0)
            return -22;
        long total = 0;
        for (size_t i = 0; i < len; i++)
            total += data[i];
        return total;
    }

    long host_ffm_clock_ms()
    {
        return g_rt.running ? cast(long) rtClockMs() : 0;
    }

    uint host_ffm_local_ip()
    {
        return g_rt.running ? g_rt.localIpBe : 0;
    }

    int host_ffm_shard_count()
    {
        return g_rt.running ? cast(int) g_rt.activeShards : 0;
    }

    int host_ffm_fd_stride()
    {
        return HostFfmOps.FD_STRIDE;
    }

    /// Reports the per-shard listener socket of the first listener (FFM
    /// v5 slot 18). The runtime supports many listeners. Each one
    /// replicates to every shard, but this slot names only the first
    /// listener's socket. Replicas of later listeners report readiness
    /// through poll_events_shard wake events, and accept routes each
    /// reported fd to its own shard.
    int host_ffm_shard_listen_fd(int shard)
    {
        if (!g_rt.running || shard < 0 || shard >= cast(int) g_rt.activeShards)
            return -1;
        return g_rt.listenFds[shard];
    }

    int host_ffm_socket_tcp()
    {
        if (!g_rt.running || g_rt.shards is null)
            return -22;
        if (g_rt.ipv6Active)
            return HostFfmOps.socketTcpV6(g_rt.shards[0]);
        return HostFfmOps.socketTcp(g_rt.shards[0]);
    }

    int host_ffm_bind(int fd, uint ipBe, int port)
    {
        if (!g_rt.running)
            return -22;
        immutable int s = shardOfFd(fd);
        if (s < 0 || port < 0 || port > 65535)
            return -22;
        if (g_rt.ipv6Active && ipBe == 0)
            return HostFfmOps.bindV6Any(g_rt.shards[s], fd, port);
        return HostFfmOps.bind(g_rt.shards[s], fd, ipBe, port);
    }

    /// Passive open for the shard path (FFM v5 slot 7). Ticket ddc7bebc9c
    /// removed the one-listener guard. A process can hold many listeners.
    /// Each listener opens on shard 0 and then replicates to every shard.
    /// NIC RSS can land a flow SYN on any queue, so each shard table needs
    /// a LISTEN slot for the port. listenFds keeps naming the first
    /// listener's per-shard socket, so the v5 shard_listen_fd slot keeps
    /// its contract. Replicas of later listeners report readiness through
    /// poll_events_shard wake events, and accept routes each fd by shard.
    int host_ffm_listen(int fd, int backlog)
    {
        if (!g_rt.running)
            return -22;
        immutable int s0 = shardOfFd(fd);
        if (s0 != 0)
            return -22;

        // Re-listen(2) on a listening socket is legal on Linux: the inner
        // SocketTable updates the backlog. The first listener updates its
        // replica backlogs too. Additional listeners keep the backlog from
        // their first listen on the replicas.
        TcpState st;
        if (g_rt.shards[0].table.stateOf(fd, st) && st == TcpState.LISTEN)
        {
            immutable int rcRe = HostFfmOps.listen(g_rt.shards[0], fd, backlog);
            if (rcRe != 0)
                return rcRe;
            if (fd == g_rt.listenFds[0])
            {
                foreach (int s; 1 .. cast(int) g_rt.activeShards)
                {
                    if (g_rt.listenFds[s] >= 0)
                        HostFfmOps.listen(g_rt.shards[s], g_rt.listenFds[s], backlog);
                }
            }
            return 0;
        }

        // A new listener after the runtime already has one.
        if (atomicLoad!(MemoryOrder.acq)(g_rt.shardsReady) != 0u)
            return listenExtra(fd, backlog);

        immutable int rc0 = HostFfmOps.listen(g_rt.shards[0], fd, backlog);
        if (rc0 != 0)
            return rc0;
        g_rt.listenFds[0] = fd;

        ubyte[4] lip;
        ubyte[16] lip6;
        ushort lport = 0;
        bool hasV6Local = false;
        bool useV6Any = false;
        if (g_rt.ipv6Active && g_rt.shards[0].table.localOfV6(fd, lip6, lport))
        {
            hasV6Local = true;
            useV6Any = isZeroIp6(lip6);
        }
        else
        {
            g_rt.shards[0].table.localOf(fd, lip, lport);
        }
        immutable uint ipBe = useV6Any ? 0u : ipv4ToBe(lip);
        immutable int port = cast(int) lport;
        for (int s = 1; s < cast(int) g_rt.activeShards; s++)
        {
            immutable int lfd = g_rt.ipv6Active
                ? HostFfmOps.socketTcpV6(g_rt.shards[s]) : HostFfmOps.socketTcp(g_rt.shards[s]);
            if (lfd < 0)
            {
                closeSecondaryListeners(s);
                return lfd;
            }
            immutable int brc = hasV6Local ? (useV6Any ? HostFfmOps.bindV6Any(g_rt.shards[s],
                    lfd, port) : HostFfmOps.bindV6(g_rt.shards[s], lfd, lip6, port)) : HostFfmOps.bind(g_rt.shards[s],
                    lfd, ipBe, port);
            if (brc != 0)
            {
                closeFdOnShard(s, lfd);
                closeSecondaryListeners(s);
                return brc;
            }
            immutable int lrc = HostFfmOps.listen(g_rt.shards[s], lfd, backlog);
            if (lrc != 0)
            {
                closeFdOnShard(s, lfd);
                closeSecondaryListeners(s);
                return lrc;
            }
            g_rt.listenFds[s] = lfd;
        }

        if (g_rt.backend == NK_HOST_BACKEND_AF_XDP && lport != 0 && g_rt.steer.isAttached())
        {
            if (!g_rt.steer.addTcpPort(lport))
            {
                g_rt.activeFlags |= NK_HOST_STATS_FLAG_XDP_STEER_ARM_FAILED;
                fprintf(stderr, "netkraft: failed to arm XDP steer for TCP port %u\n",
                        cast(uint) lport);
            }
        }

        atomicStore!(MemoryOrder.rel)(g_rt.shardsReady, 1u);
        return 0;
    }

    int host_ffm_accept(int fd, uint* ip, int* port)
    {
        if (!g_rt.running)
            return -22;
        immutable int s = shardOfFd(fd);
        if (s < 0)
            return -22;
        return HostFfmOps.accept(g_rt.shards[s], fd, ip, port);
    }

    long host_ffm_recv(int fd, ubyte* buf, size_t len)
    {
        if (!g_rt.running)
            return -22;
        immutable int s = shardOfFd(fd);
        if (s < 0)
            return -22;
        return HostFfmOps.recv(g_rt.shards[s], fd, buf, len);
    }

    /// Thread affinity: callers must run on the owner thread of the fd shard.
    /// AF_XDP TX producer state is non-atomic.
    long host_ffm_send(int fd, const(ubyte)* data, size_t len, int flushNow)
    {
        if (!g_rt.running)
            return -22;
        immutable int s = shardOfFd(fd);
        if (s < 0)
            return -22;
        immutable ulong nowMs = rtClockMs();
        g_rt.shards[s].setClockUs(rtClockUs());
        if (g_rt.backend == NK_HOST_BACKEND_AF_XDP)
            return HostFfmOps.send(g_rt.shards[s], g_rt.xdpQueues[s], fd, data,
                    len, nowMs, flushNow);
        return HostFfmOps.send(g_rt.shards[s], g_rt.fdQueues[s], fd, data, len, nowMs, flushNow);
    }

    /// Thread affinity: callers must run on the owner thread of the fd shard.
    int host_ffm_shutdown_wr(int fd)
    {
        if (!g_rt.running)
            return -22;
        immutable int s = shardOfFd(fd);
        if (s < 0)
            return -22;
        immutable ulong nowMs = rtClockMs();
        if (g_rt.backend == NK_HOST_BACKEND_AF_XDP)
            return HostFfmOps.shutdownWr(g_rt.shards[s], g_rt.xdpQueues[s], fd, nowMs);
        return HostFfmOps.shutdownWr(g_rt.shards[s], g_rt.fdQueues[s], fd, nowMs);
    }

    /// Thread affinity: callers must run on the owner thread of the fd shard.
    int host_ffm_close(int fd)
    {
        if (!g_rt.running)
            return -22;
        immutable int s = shardOfFd(fd);
        if (s < 0)
            return -22;
        immutable ulong nowMs = rtClockMs();
        // Ticket f51d0f4df6: closing a listener propagates to its
        // replicas before the primary slot dies, so the endpoint
        // match can still read the primary's local address.
        if (s == 0)
            closeListenReplicas(fd);
        if (g_rt.backend == NK_HOST_BACKEND_AF_XDP)
            return HostFfmOps.close(g_rt.shards[s], g_rt.xdpQueues[s], fd, nowMs);
        return HostFfmOps.close(g_rt.shards[s], g_rt.fdQueues[s], fd, nowMs);
    }

    int host_ffm_ready(int fd)
    {
        if (!g_rt.running)
            return 0;
        immutable int s = shardOfFd(fd);
        if (s < 0)
            return 0;
        return HostFfmOps.ready(g_rt.shards[s], fd);
    }

    /// Reports the pending receive-queue byte count for fd (FFM v6
    /// slot 28), the count ioctl(FIONREAD) answers with on Linux. TCP
    /// reports the bytes staged in its receive ring. UDP reports 0.
    /// Returns -22 when the runtime is down or the fd names no shard.
    /// The query never consumes data.
    long host_ffm_pending_bytes(int fd)
    {
        if (!g_rt.running)
            return -22;
        immutable int s = shardOfFd(fd);
        if (s < 0)
            return -22;
        return HostFfmOps.pendingBytes(g_rt.shards[s], fd);
    }

    /// Starts an active open on fd toward big-endian ipBe and host-order
    /// port (FFM v5 slot 24). Routes to the owning shard, stages the SYN
    /// on that shard's queue, and flushes it. Maps the in-progress TCP
    /// handshake to -EINPROGRESS (-115), like connect(2) on a
    /// non-blocking socket. Thread affinity matches host_ffm_send.
    int host_ffm_connect(int fd, uint ipBe, int port)
    {
        if (!g_rt.running)
            return -22;
        immutable int s = shardOfFd(fd);
        if (s < 0)
            return -22;
        immutable ulong nowMs = rtClockMs();
        g_rt.shards[s].setClockUs(rtClockUs());
        if (g_rt.backend == NK_HOST_BACKEND_AF_XDP)
            return HostFfmOps.connect(g_rt.shards[s], g_rt.xdpQueues[s], fd, ipBe, port, nowMs, 1);
        return HostFfmOps.connect(g_rt.shards[s], g_rt.fdQueues[s], fd, ipBe, port, nowMs, 1);
    }

    /// Reports the sticky per-fd error as a positive errno (FFM v5 slot
    /// 25), 0 when none, -22 for a non-socket fd. Carries ECONNREFUSED
    /// and ETIMEDOUT from a failed connect and ECONNRESET from a reset.
    int host_ffm_so_error(int fd)
    {
        if (!g_rt.running)
            return -22;
        immutable int s = shardOfFd(fd);
        if (s < 0)
            return -22;
        return HostFfmOps.soError(g_rt.shards[s], fd);
    }

    /// Records the SO_REUSEADDR preference (FFM v5 slot 27). Returns
    /// -22 for a non-socket fd.
    int host_ffm_set_reuse(int fd, int on)
    {
        if (!g_rt.running)
            return -22;
        immutable int s = shardOfFd(fd);
        if (s < 0)
            return -22;
        return HostFfmOps.setReuse(g_rt.shards[s], fd, on);
    }

    /// Writes the socket's local endpoint (FFM v5 slot 26): big-endian
    /// numeric IPv4 and host-order port. Returns -22 for a non-socket fd.
    int host_ffm_local_addr(int fd, uint* ipBe, int* port)
    {
        if (!g_rt.running)
            return -22;
        immutable int s = shardOfFd(fd);
        if (s < 0)
            return -22;
        return HostFfmOps.localAddr(g_rt.shards[s], fd, ipBe, port);
    }

    int host_ffm_flush_tx()
    {
        return host_ffm_flush_tx_shard(0);
    }

    /// Thread affinity: callers must run on the owner thread of shard.
    int host_ffm_flush_tx_shard(int shard)
    {
        if (!g_rt.running || shard < 0 || shard >= cast(int) g_rt.activeShards)
            return -22;
        g_rt.shards[shard].setClockUs(rtClockUs());
        immutable ulong nowMs = rtClockMs();
        if (g_rt.backend == NK_HOST_BACKEND_AF_XDP)
        {
            if (g_rt.shards[shard].txHoldLen > 0)
            {
                g_rt.xdpQueues[shard].flushAllTx();
                g_rt.shards[shard].retryHeldTx(g_rt.xdpQueues[shard]);
            }
            if (g_rt.shards[shard].txHoldLen == 0)
                g_rt.shards[shard].drainPendingTx(g_rt.xdpQueues[shard], nowMs, 64);
            return cast(int) g_rt.xdpQueues[shard].flushAllTx();
        }
        if (g_rt.shards[shard].txHoldLen > 0)
        {
            g_rt.fdQueues[shard].flushAllTx();
            g_rt.shards[shard].retryHeldTx(g_rt.fdQueues[shard]);
        }
        if (g_rt.shards[shard].txHoldLen == 0)
            g_rt.shards[shard].drainPendingTx(g_rt.fdQueues[shard], nowMs, 64);
        return cast(int) g_rt.fdQueues[shard].flushAllTx();
    }

    /// Thread affinity: callers must run on the owner thread of shard.
    int host_ffm_poll_events_shard(int shard, int* outPairs, int maxEvents)
    {
        if (!g_rt.running || shard < 0 || shard >= cast(int) g_rt.activeShards)
            return 0;
        if (shard > 0 && atomicLoad!(MemoryOrder.acq)(g_rt.shardsReady) == 0u)
            return 0;

        if (g_rt.activeShards > 1)
        {
            g_rt.shards[shard].syncArpUpdates();
            if (g_rt.ipv6Active)
                g_rt.shards[shard].syncNdpUpdates();
        }
        if (g_rt.netlinkActive)
        {
            if (shard == 0)
            {
                immutable ulong nlNowNs = monotonicNs();
                if (nlNowNs >= atomicLoad!(MemoryOrder.acq)(g_rt.nextNetlinkPollNs))
                {
                    NetlinkEvent[32] nlEvents;
                    foreach (_; 0 .. 32)
                    {
                        immutable size_t nlCount = g_rt.netlinkSync.poll(nlEvents[]);
                        if (nlCount == 0)
                            break;
                        foreach (i; 0 .. nlCount)
                            g_rt.netlinkBus.broadcast(nlEvents[i]);
                    }
                    atomicStore!(MemoryOrder.rel)(g_rt.nextNetlinkPollNs, nlNowNs + 5_000_000UL);
                }
            }
            g_rt.netlinkBus.drainTo(cast(ushort) shard, g_rt.shards[shard], rtClockMs());
        }
        if (shard == 0 && g_rt.statsMap !is null)
        {
            immutable ulong stNowNs = monotonicNs();
            if (stNowNs >= atomicLoad!(MemoryOrder.acq)(g_rt.nextStatsPubNs))
            {
                publishStatsSnapshot();
                atomicStore!(MemoryOrder.rel)(g_rt.nextStatsPubNs, stNowNs + 250_000_000UL);
            }
        }

        RxCtx rxCtx;
        rxCtx.shard = shard;
        rxCtx.nowMs = rtClockMs();
        g_rt.shards[shard].setClockUs(rtClockUs());

        if (g_rt.backend == NK_HOST_BACKEND_AF_XDP)
        {
            auto q = &g_rt.xdpQueues[shard];
            if (g_rt.shards[shard].txHoldLen > 0)
            {
                q.flushAllTx();
                g_rt.shards[shard].retryHeldTx(*q);
            }
            if (g_rt.shards[shard].txHoldLen == 0)
                q.pollRxDirect(&rxDirectXdpSink, &rxCtx, 64);
            g_rt.shards[shard].tickShardTimers(*q, rxCtx.nowMs);
            if (g_rt.shards[shard].txHoldLen == 0)
                g_rt.shards[shard].drainPendingTx(*q, rxCtx.nowMs, 64);
            if (q.txPending() > 0)
                q.flushAllTx();
        }
        else
        {
            auto q = &g_rt.fdQueues[shard];
            if (g_rt.shards[shard].txHoldLen > 0)
            {
                q.flushAllTx();
                g_rt.shards[shard].retryHeldTx(*q);
            }
            if (g_rt.shards[shard].txHoldLen == 0)
                q.pollRxDirect(&rxDirectFdSink, &rxCtx, 64);
            g_rt.shards[shard].tickShardTimers(*q, rxCtx.nowMs);
            if (g_rt.shards[shard].txHoldLen == 0)
                g_rt.shards[shard].drainPendingTx(*q, rxCtx.nowMs, 64);
            if (q.txPending() > 0)
                q.flushAllTx();
        }

        return HostFfmOps.drainWakeEvents(g_rt.shards[shard], outPairs, maxEvents);
    }

    int host_ffm_poll_events(int* outPairs, int maxEvents)
    {
        return host_ffm_poll_events_shard(0, outPairs, maxEvents);
    }

    int host_ffm_idle_yield()
    {
        sched_yield();
        return 0;
    }

    int host_ffm_wait_shard(int shard, long timeoutNs)
    {
        if (!g_rt.running || shard < 0 || shard >= cast(int) g_rt.activeShards)
            return -1;
        if (timeoutNs <= 0)
            return 0;

        if (atomicExchangeU32(g_rt.wakeFlags[shard], 0u) != 0u)
        {
            drainEventFd(g_rt.wakeFds[shard]);
            return 1;
        }

        immutable ulong nowNs = monotonicNs();
        ulong deadlineNs = cast(ulong) timeoutNs > ulong.max - nowNs ? ulong.max
            : nowNs + cast(ulong) timeoutNs;

        // Bound sleep by the earliest armed TCP or 2MSL timer on this shard.
        immutable ulong tMs = g_rt.shards[shard].nextTimerDeadlineMs();
        if (tMs != ulong.max)
        {
            immutable ulong timerOffNs = tMs > ulong.max / 1_000_000UL ? ulong.max
                : tMs * 1_000_000UL;
            immutable ulong timerNs = timerOffNs > ulong.max - g_rt.startNs
                ? ulong.max : g_rt.startNs + timerOffNs;
            if (timerNs <= nowNs)
                return 1;
            if (timerNs < deadlineNs)
                deadlineNs = timerNs;
        }
        // Bound sleep by sub-ms BBR pacing deadline when pending.
        immutable ulong pUs = g_rt.shards[shard].nextPacingDeadlineUs();
        bool subMsPacing = false;
        if (pUs != ulong.max)
        {
            immutable ulong pOffNs = pUs > ulong.max / 1_000UL ? ulong.max : pUs * 1_000UL;
            immutable ulong pNs = pOffNs > ulong.max - g_rt.startNs ? ulong.max
                : g_rt.startNs + pOffNs;
            if (pNs <= nowNs)
                return 1;
            if (pNs < deadlineNs)
            {
                deadlineNs = pNs;
                subMsPacing = (pNs - nowNs) < 1_000_000UL;
            }
        }
        if (subMsPacing)
        {
            immutable ulong waitNs = deadlineNs - nowNs;
            if (waitNs > 100_000UL)
            {
                timespec req;
                req.tv_sec = 0;
                req.tv_nsec = cast(long) waitNs;
                nanosleep(&req, null);
                return 1;
            }
            while (monotonicNs() < deadlineNs)
            {
                if (atomicExchangeU32(g_rt.wakeFlags[shard], 0u) != 0u)
                {
                    drainEventFd(g_rt.wakeFds[shard]);
                    return 1;
                }
                sched_yield();
            }
            return 1;
        }

        immutable int rxFd = rxFdOfShard(shard);
        immutable int wfd = g_rt.wakeFds[shard];

        // Short adaptive busy-spin avoids syscalls under steady load.
        if (g_rt.spinUs > 0)
        {
            immutable ulong spinBudgetNs = cast(ulong) g_rt.spinUs * 1_000UL;
            immutable ulong spinEnd = spinBudgetNs > ulong.max - nowNs ? deadlineNs
                : (nowNs + spinBudgetNs < deadlineNs ? nowNs + spinBudgetNs : deadlineNs);
            while (monotonicNs() < spinEnd)
            {
                if (atomicExchangeU32(g_rt.wakeFlags[shard], 0u) != 0u)
                {
                    drainEventFd(wfd);
                    return 1;
                }
                if (g_rt.backend == NK_HOST_BACKEND_AF_XDP && g_rt.xdpQueues !is null)
                {
                    if (g_rt.xdpQueues[shard].hasRxPending())
                        return 1;
                }
                else if (rxFd >= 0)
                {
                    pollfd rp = {rxFd, POLLIN, 0};
                    if (poll(&rp, 1, 0) > 0)
                        return 1;
                }
            }
        }

        atomicStore!(MemoryOrder.seq)(g_rt.sleepingFlags[shard], 1u);
        if (atomicExchangeU32(g_rt.wakeFlags[shard], 0u) != 0u)
        {
            atomicStore!(MemoryOrder.rel)(g_rt.sleepingFlags[shard], 0u);
            drainEventFd(wfd);
            return 1;
        }
        if (g_rt.backend == NK_HOST_BACKEND_AF_XDP && g_rt.xdpQueues !is null
                && g_rt.xdpQueues[shard].hasRxPending())
        {
            atomicStore!(MemoryOrder.rel)(g_rt.sleepingFlags[shard], 0u);
            return 1;
        }

        immutable ulong curNs = monotonicNs();
        if (curNs >= deadlineNs)
        {
            atomicStore!(MemoryOrder.rel)(g_rt.sleepingFlags[shard], 0u);
            return tMs != ulong.max ? 1 : 0;
        }

        immutable ulong remNs = deadlineNs - curNs;
        ulong remMs = (remNs + 999_999UL) / 1_000_000UL;
        if (remMs == 0)
            remMs = 1;
        if (remMs > cast(ulong) int.max)
            remMs = cast(ulong) int.max;

        pollfd[3] pfds;
        uint nfds = 0;
        int nlIdx = -1;
        if (rxFd >= 0)
        {
            pfds[nfds] = pollfd(rxFd, POLLIN, 0);
            nfds += 1;
        }
        if (wfd >= 0)
        {
            pfds[nfds] = pollfd(wfd, POLLIN, 0);
            nfds += 1;
        }
        if (shard == 0 && g_rt.netlinkActive)
        {
            immutable int nlFd = g_rt.netlinkSync.fd();
            if (nlFd >= 0)
            {
                nlIdx = cast(int) nfds;
                pfds[nfds] = pollfd(nlFd, POLLIN, 0);
                nfds += 1;
            }
        }

        int pr = 0;
        while (nfds > 0)
        {
            pr = poll(pfds.ptr, nfds, cast(int) remMs);
            if (pr >= 0 || errno != EINTR)
                break;
            immutable ulong retryNow = monotonicNs();
            if (retryNow >= deadlineNs)
            {
                pr = 0;
                break;
            }
            immutable ulong retryRemNs = deadlineNs - retryNow;
            remMs = (retryRemNs + 999_999UL) / 1_000_000UL;
            if (remMs == 0)
                remMs = 1;
            if (remMs > cast(ulong) int.max)
                remMs = cast(ulong) int.max;
        }

        atomicStore!(MemoryOrder.rel)(g_rt.sleepingFlags[shard], 0u);
        if (nlIdx >= 0 && pr > 0 && (pfds[nlIdx].revents & POLLIN) != 0)
            atomicStore!(MemoryOrder.rel)(g_rt.nextNetlinkPollNs, 0UL);
        drainEventFd(wfd);
        if (atomicExchangeU32(g_rt.wakeFlags[shard], 0u) != 0u)
            return 1;
        return pr > 0 ? 1 : 0;
    }

    int host_ffm_wakeup_shard(int shard)
    {
        if (!g_rt.running || shard < 0 || shard >= cast(int) g_rt.activeShards)
            return -1;
        atomicStore!(MemoryOrder.seq)(g_rt.wakeFlags[shard], 1u);
        if (atomicLoad!(MemoryOrder.seq)(g_rt.sleepingFlags[shard]) != 0u)
        {
            immutable int wfd = g_rt.wakeFds[shard];
            if (wfd >= 0)
            {
                ulong one = 1;
                write(wfd, &one, ulong.sizeof);
            }
        }
        return 0;
    }
}

private void closeFdOnShard(int s, int fd) @trusted
{
    immutable ulong nowMs = rtClockMs();
    if (g_rt.backend == NK_HOST_BACKEND_AF_XDP && g_rt.xdpQueues !is null)
        HostFfmOps.close(g_rt.shards[s], g_rt.xdpQueues[s], fd, nowMs);
    else if (g_rt.fdQueues !is null)
        HostFfmOps.close(g_rt.shards[s], g_rt.fdQueues[s], fd, nowMs);
}

/// Closes secondary shard listeners created during a failed host_ffm_listen.
/// Shard 0's fd stays owned by the caller, who must close it on error.
private void closeSecondaryListeners(int upto) @trusted
{
    for (int j = 1; j < upto; j++)
    {
        if (g_rt.listenFds[j] >= 0)
        {
            closeFdOnShard(j, g_rt.listenFds[j]);
            g_rt.listenFds[j] = -1;
        }
    }
    g_rt.listenFds[0] = -1;
}

/// Passive open for a listener that joins after the runtime already has
/// one (ticket ddc7bebc9c). The caller's socket listens on shard 0 first.
/// On a multi-queue runtime the runtime then replicates it to shards
/// 1..activeShards-1, because NIC RSS can land a flow of this port on any
/// queue and each shard accepts from its own table. A failed replication
/// closes every replica made during this call and returns the first
/// negative code. The shard-0 socket stays listening, and the caller owns
/// and closes it, matching the first listener. listenFds keeps reporting
/// the first listener, so the v5 shard_listen_fd contract is unchanged.
/// Replicas of this listener report readiness through poll_events_shard
/// wake events, and accept routes each reported fd to its shard.
private int listenExtra(int fd, int backlog) @trusted @nogc nothrow
{
    immutable int rc0 = HostFfmOps.listen(g_rt.shards[0], fd, backlog);
    if (rc0 != 0)
        return rc0;

    ubyte[4] lip;
    ubyte[16] lip6;
    ushort lport = 0;
    bool hasV6Local = false;
    bool useV6Any = false;
    if (g_rt.ipv6Active && g_rt.shards[0].table.localOfV6(fd, lip6, lport))
    {
        hasV6Local = true;
        useV6Any = isZeroIp6(lip6);
    }
    else
    {
        g_rt.shards[0].table.localOf(fd, lip, lport);
    }

    if (g_rt.activeShards > 1)
    {
        immutable int rrc = replicateExtraListener(lip, lip6, hasV6Local,
                useV6Any, lport, backlog);
        if (rrc != 0)
            return rrc;
    }

    if (g_rt.backend == NK_HOST_BACKEND_AF_XDP && lport != 0 && g_rt.steer.isAttached())
    {
        if (!g_rt.steer.addTcpPort(lport))
        {
            g_rt.activeFlags |= NK_HOST_STATS_FLAG_XDP_STEER_ARM_FAILED;
            fprintf(stderr, "netkraft: failed to arm XDP steer for TCP port %u\n",
                    cast(uint) lport);
        }
    }
    return 0;
}

/// Replicates a listening shard-0 socket onto shards 1..activeShards-1 for
/// listenExtra. Each replica binds the same local endpoint and listens with
/// the same backlog. On failure, closeCreatedReplicas closes every replica
/// made during this call and the helper returns the first negative code.
private int replicateExtraListener(const ref ubyte[4] lip, const ref ubyte[16] lip6,
        bool hasV6Local, bool useV6Any, ushort lport, int backlog) @trusted @nogc nothrow
{
    immutable uint ipBe = useV6Any ? 0u : ipv4ToBe(lip);
    immutable int port = cast(int) lport;
    int[HOST_MAX_SHARDS] created = -1;
    for (int s = 1; s < cast(int) g_rt.activeShards; s++)
    {
        immutable int lfd = g_rt.ipv6Active
            ? HostFfmOps.socketTcpV6(g_rt.shards[s]) : HostFfmOps.socketTcp(g_rt.shards[s]);
        if (lfd < 0)
        {
            closeCreatedReplicas(created);
            return lfd;
        }
        created[s] = lfd;
        immutable int brc = hasV6Local ? (useV6Any ? HostFfmOps.bindV6Any(g_rt.shards[s],
                lfd, port) : HostFfmOps.bindV6(g_rt.shards[s], lfd, lip6, port)) : HostFfmOps.bind(
                g_rt.shards[s], lfd, ipBe, port);
        if (brc != 0)
        {
            closeCreatedReplicas(created);
            return brc;
        }
        immutable int lrc = HostFfmOps.listen(g_rt.shards[s], lfd, backlog);
        if (lrc != 0)
        {
            closeCreatedReplicas(created);
            return lrc;
        }
    }
    return 0;
}

/// Closes the replica fds created during one replicateExtraListener call.
/// Used only on the failure path, so the array holds this call's fds alone.
private void closeCreatedReplicas(ref int[HOST_MAX_SHARDS] created) @trusted @nogc nothrow
{
    foreach (int s, int lfd; created)
    {
        if (lfd >= 0)
        {
            closeFdOnShard(s, lfd);
            created[s] = -1;
        }
    }
}

/// Propagates the close of a shard-0 listener to its per-shard replicas
/// (ticket f51d0f4df6). listenExtra replicates every listener onto
/// shards 1..activeShards-1, and until now only the failed-listen paths
/// closed those replicas. A closed listener left its replicas LISTEN:
/// the port stayed owned by the runtime replica slots, and listener
/// churn accumulated LISTEN sockets with their backlog memory.
/// A shard holds one LISTEN socket per local port, the same invariant
/// netkraft_host_listen_replica relies on. So the replica of a
/// listener is the secondary-shard LISTEN socket whose local endpoint
/// matches: the tracked listenFds entry when it names that socket,
/// otherwise the single endpoint match in the shard table. The helper
/// runs before the primary slot closes, so the match can read the
/// primary's endpoint. A non-listener fd returns first and pays only
/// the stateOf query. Closing the first listener also clears the
/// listenFds registry, so shard_listen_fd and the re-listen backlog
/// update stop naming a dead socket.
private void closeListenReplicas(int fd) @trusted
{
    TcpState st;
    if (!g_rt.shards[0].table.stateOf(fd, st) || st != TcpState.LISTEN)
        return;
    immutable bool first = fd == g_rt.listenFds[0];

    ubyte[4] lip;
    ubyte[16] lip6;
    ushort lport = 0;
    bool hasV6Local = false;
    bool useV6Any = false;
    if (g_rt.ipv6Active && g_rt.shards[0].table.localOfV6(fd, lip6, lport))
    {
        hasV6Local = true;
        useV6Any = isZeroIp6(lip6);
    }
    else
    {
        g_rt.shards[0].table.localOf(fd, lip, lport);
    }

    for (int s = 1; s < cast(int) g_rt.activeShards; s++)
    {
        int target = -1;
        immutable int tracked = g_rt.listenFds[s];
        if (tracked >= 0)
        {
            ubyte[4] tlip;
            ubyte[16] tlip6;
            ushort tport = 0;
            bool tMatch = false;
            if (hasV6Local)
            {
                if (g_rt.shards[s].table.localOfV6(tracked, tlip6, tport))
                    tMatch = tport == lport && (useV6Any || tlip6[] == lip6[]);
            }
            else
            {
                if (g_rt.shards[s].table.localOf(tracked, tlip, tport))
                    tMatch = tport == lport && tlip[] == lip[];
            }
            if (tMatch)
                target = tracked;
        }
        if (target < 0 && lport != 0)
        {
            // The replica is the single LISTEN socket with this local
            // endpoint, exactly as netkraft_host_listen_replica finds it.
            immutable int base = s * HostFfmOps.FD_STRIDE;
            foreach (int idx; 0 .. HostFfmOps.FD_STRIDE)
            {
                immutable int rfd = base + idx;
                TcpState rst;
                if (!g_rt.shards[s].table.stateOf(rfd, rst) || rst != TcpState.LISTEN)
                    continue;
                bool match = false;
                if (hasV6Local)
                {
                    ubyte[16] r6;
                    ushort rp = 0;
                    if (g_rt.shards[s].table.localOfV6(rfd, r6, rp))
                        match = rp == lport && (useV6Any || r6[] == lip6[]);
                }
                else
                {
                    ubyte[4] r4;
                    ushort rp = 0;
                    if (g_rt.shards[s].table.localOf(rfd, r4, rp))
                        match = rp == lport && r4[] == lip[];
                }
                if (match)
                {
                    target = rfd;
                    break;
                }
            }
        }
        if (target >= 0)
        {
            closeFdOnShard(s, target);
            if (g_rt.listenFds[s] == target)
                g_rt.listenFds[s] = -1;
        }
    }
    if (first)
        g_rt.listenFds[0] = -1;
}

// ---------------------------------------------------------------------------
// Public C lifecycle API (src/netkraft/plat/host/host_abi.h)
// ---------------------------------------------------------------------------

// Reports the listener replica that a secondary shard holds for the port
/// of listen_fd. listen_fd must name a LISTEN socket that shard 0 opened
/// through listen. Each listener replicates to every shard (ticket
/// ddc7bebc9c), so every shard s > 0 owns exactly one LISTEN socket with
/// the same local port. A shim pump uses this reply to route readiness
/// for that replica back to the app fd that owns the listener, and to
/// drain that replica's backlog (ticket 81b723273a). Returns the replica
/// descriptor, or -1 when the runtime is not active, shard is not a
/// secondary shard, listen_fd is not a shard-0 listener, or no LISTEN
/// socket on that shard owns the port.
export extern (C) int netkraft_host_listen_replica(int listen_fd, int shard) @trusted @nogc nothrow
{
    if (!g_rt.running || shard <= 0 || shard >= cast(int) g_rt.activeShards)
        return -1;
    if (shardOfFd(listen_fd) != 0)
        return -1;
    TcpState st;
    if (!g_rt.shards[0].table.stateOf(listen_fd, st) || st != TcpState.LISTEN)
        return -1;
    immutable ushort port = g_rt.shards[0].table.localPortOf(listen_fd);
    if (port == 0)
        return -1;
    immutable int base = shard * HostFfmOps.FD_STRIDE;
    foreach (int idx; 0 .. HostFfmOps.FD_STRIDE)
    {
        immutable int fd = base + idx;
        TcpState st2;
        if (g_rt.shards[shard].table.stateOf(fd, st2) && st2 == TcpState.LISTEN
                && g_rt.shards[shard].table.localPortOf(fd) == port)
            return fd;
    }
    return -1;
}

version (unittest)
{
    /// Test seam: opens a TCP socket on one shard. The public ABI always
    /// opens on shard 0, so a deterministic test cannot otherwise build a
    /// client flow that lives on a secondary shard. The symbol exists in
    /// test builds only; production library builds exclude it.
    export extern (C) int netkraft_host_test_socket_on_shard(int shard) @trusted @nogc nothrow
    {
        if (!g_rt.running || shard < 0 || shard >= cast(int) g_rt.activeShards)
            return -1;
        if (g_rt.ipv6Active)
            return HostFfmOps.socketTcpV6(g_rt.shards[shard]);
        return HostFfmOps.socketTcp(g_rt.shards[shard]);
    }
}

/// Returns the compiled NK_HOST_ABI_VERSION value for runtime negotiation.
export extern (C) uint netkraft_host_abi_version() @safe @nogc nothrow
{
    return NK_HOST_ABI_VERSION;
}

/// Starts the Linux multi-shard host runtime, registers FFM v5, and returns
/// the registered ABI table pointer. Returns null on error.
export extern (C) const(FfmAbiTable)* netkraft_host_init(const(NetkraftHostConfig)* cfg) @trusted @nogc nothrow
{
    if (g_rt.running || cfg is null || cfg.struct_size < NK_HOST_CONFIG_V1_SIZE)
        return null;
    if (cfg.backend > NK_HOST_BACKEND_AF_XDP)
        return null;

    uint ringBytes = NK_HOST_DEFAULT_RING_BYTES;
    if (cfg.struct_size >= NK_HOST_CONFIG_V1_SIZE && cfg.ring_bytes != 0)
        ringBytes = cfg.ring_bytes;
    if (ringBytes < NK_HOST_MIN_RING_BYTES || ringBytes > NK_HOST_MAX_RING_BYTES
            || (ringBytes & (ringBytes - 1)) != 0)
        return null;

    ushort nq = cfg.queues == 0 ? 1 : cfg.queues;
    if (nq > HOST_MAX_SHARDS)
        return null;
    if ((cfg.backend == NK_HOST_BACKEND_TAP || cfg.backend == NK_HOST_BACKEND_RAW) && nq != 1)
        return null;

    const(char)[] devName;
    if (cfg.dev_name !is null)
    {
        immutable size_t dlen = strlen(cfg.dev_name);
        if (dlen > 15)
            return null;
        devName = cfg.dev_name[0 .. dlen];
    }
    if (cfg.backend != NK_HOST_BACKEND_LOOPBACK && devName.length == 0)
        return null;

    ubyte[4] ip = cfg.ip_be != 0 ? beToIpv4(cfg.ip_be) : cast(ubyte[4])[
        10, 88, 0, 2
    ];
    ubyte[4] netmask = cfg.netmask_be != 0
        ? beToIpv4(cfg.netmask_be) : cast(ubyte[4])[255, 255, 255, 0];
    ubyte[4] gw = cfg.gw_be != 0 ? beToIpv4(cfg.gw_be) : cast(ubyte[4])[
        10, 88, 0, 1
    ];
    ubyte[6] mac = cfg.has_mac != 0 ? cfg.mac : cast(ubyte[6])[
        0x02, 0, 0, 0, 0, 2
    ];
    ubyte[16] ip6;
    ubyte prefixLen6 = 64;
    ubyte[16] gw6;
    ushort mtu = 1500;
    bool mtuFromEnv = false;
    bool reqTxCsum = false;
    bool enableIpv6 = false;
    CongestionAlgo ccAlgo = CongestionAlgo.newReno;
    immutable ulong cfgFlags = cfg.struct_size >= NetkraftHostConfig.sizeof ? cfg.flags : 0UL;
    if ((cfgFlags & NK_HOST_FLAG_ENABLE_IPV6) != 0)
        enableIpv6 = true;

    if (const(char)* ccEnv = getenv("NETKRAFT_CC"))
    {
        const(char)[] cc = ccEnv[0 .. strlen(ccEnv)];
        if (cc == "cubic")
            ccAlgo = CongestionAlgo.cubic;
        else if (cc == "bbr")
            ccAlgo = CongestionAlgo.bbr;
        else if (cc == "reno" || cc == "newreno")
            ccAlgo = CongestionAlgo.newReno;
    }

    if (const(char)* mtuEnv = getenv("NETKRAFT_MTU"))
    {
        uint mv;
        if (parseEnvUint(mtuEnv[0 .. strlen(mtuEnv)], mv) && mv >= 576 && mv <= 9000)
        {
            mtu = cast(ushort) mv;
            mtuFromEnv = true;
        }
    }
    if (const(char)* csEnv = getenv("NETKRAFT_TX_CSUM"))
    {
        const(char)[] cs = csEnv[0 .. strlen(csEnv)];
        if (cs == "1" || cs == "true" || cs == "on")
            reqTxCsum = true;
    }

    // Active-open budget for every shard table (ticket d54f7295cf).
    // Unset or invalid keeps the pinned model default of 75 s.
    ulong connEstMs = 0UL;
    if (const(char)* ctEnv = getenv("NETKRAFT_CONNECT_TIMEOUT_MS"))
    {
        uint cv;
        if (parseEnvUint(ctEnv[0 .. strlen(ctEnv)], cv) && cv > 0 && cv <= NK_CONNECT_TIMEOUT_MAX_MS)
            connEstMs = cv;
    }

    if (const(char)* ip6Env = getenv("NETKRAFT_IP6"))
    {
        ubyte[16] parsed6;
        if (parseEnvIpv6(ip6Env[0 .. strlen(ip6Env)], parsed6))
        {
            ip6 = parsed6;
            enableIpv6 = true;
        }
    }

    if (devName.length > 0)
    {
        HostIfInfo info;
        if (discoverHostIf(devName, info))
        {
            if (cfg.ip_be == 0 && info.hasIp)
                ip = info.ip;
            if (cfg.netmask_be == 0 && info.hasNetmask)
                netmask = info.netmask;
            if (cfg.gw_be == 0 && info.hasGateway)
                gw = info.gateway;
            if (cfg.has_mac == 0 && info.hasMac)
                mac = info.mac;
            if (isZeroIp6(ip6) && info.hasIp6)
            {
                ip6 = info.ip6;
                prefixLen6 = info.prefixLen6 > 0 ? info.prefixLen6 : 64;
                enableIpv6 = true;
            }
            if (info.hasGateway6)
                gw6 = info.gateway6;
            if (!mtuFromEnv && info.hasMtu)
                mtu = info.mtu;
        }
    }

    g_rt = HostShardState.init;
    g_rt.backend = cfg.backend;
    g_rt.activeShards = nq;
    g_rt.activeRingBytes = ringBytes;
    g_rt.spinUs = cfg.spin_us;
    g_rt.localIpBe = ipv4ToBe(ip);
    g_rt.startNs = monotonicNs();
    g_rt.ipv6Active = enableIpv6;
    g_rt.localIp6 = ip6;
    g_rt.prefixLen6 = prefixLen6;
    g_rt.gw6 = gw6;
    g_rt.activeMtu = mtu;
    g_rt.activeCcAlgo = cast(uint) ccAlgo;
    g_rt.activeFlags = enableIpv6 ? cast(uint) NK_HOST_FLAG_ENABLE_IPV6 : 0u;
    g_rt.statsFd = -1;

    // Allocate shards via mmap (+ MADV_HUGEPAGE hint) to avoid static BSS bloat.
    g_rt.shards = cast(HostShard*) allocArena(cast(size_t) nq * HostShard.sizeof,
            g_rt.shardsBytes, true);
    if (g_rt.shards is null)
    {
        netkraft_host_shutdown();
        return null;
    }

    Ipv4Config icfg;
    icfg.localIp = ip;
    icfg.netmask = netmask;
    icfg.gateway = gw;
    icfg.localMac = mac;
    icfg.mtu = mtu;

    Ipv6Config icfg6;
    icfg6.localIp = ip6;
    icfg6.prefixLen = prefixLen6;
    icfg6.gateway = gw6;
    icfg6.localMac = mac;
    icfg6.mtu = mtu;
    icfg6.skipDad = true;

    g_rt.arpBus.init(nq);
    if (enableIpv6)
        g_rt.ndpBus.init(nq);
    g_rt.netlinkBus.init(nq);
    if (cfg.backend != NK_HOST_BACKEND_LOOPBACK && devName.length > 0)
    {
        if (g_rt.netlinkSync.open(devName))
        {
            g_rt.netlinkSync.requestDump();
            atomicStore!(MemoryOrder.rel)(g_rt.nextNetlinkPollNs, 0UL);
            g_rt.netlinkActive = true;
        }
    }
    immutable FlowSteerConfig steerCfg = (cfg.backend == NK_HOST_BACKEND_AF_XDP && nq > 1) ? FlowSteerConfig
        .hardwareTrust() : FlowSteerConfig.defaultSoftware();

    immutable size_t arenaLen = cast(size_t) HostShardLimits.maxTcp * cast(size_t) ringBytes;
    foreach (ushort s; 0 .. nq)
    {
        if (!g_rt.shards[s].init(s, nq, icfg, steerCfg))
        {
            netkraft_host_shutdown();
            return null;
        }
        g_rt.txArenas[s] = cast(ubyte*) allocArena(arenaLen, g_rt.txArenaBytes[s], true);
        g_rt.rxArenas[s] = cast(ubyte*) allocArena(arenaLen, g_rt.rxArenaBytes[s], true);
        if (g_rt.txArenas[s] is null || g_rt.rxArenas[s] is null
                || !g_rt.shards[s].attachRingArenas(g_rt.txArenas[s][0 .. arenaLen],
                    g_rt.rxArenas[s][0 .. arenaLen], ringBytes))
        {
            netkraft_host_shutdown();
            return null;
        }
        g_rt.shards[s].attachArpBus(&g_rt.arpBus);
        g_rt.shards[s].setCongestionAlgo(ccAlgo);
        g_rt.shards[s].setConnectTimeoutMs(connEstMs);
        if (enableIpv6)
        {
            if (!g_rt.shards[s].initV6(icfg6))
            {
                netkraft_host_shutdown();
                return null;
            }
            g_rt.shards[s].attachNdpBus(&g_rt.ndpBus);
        }
        g_rt.listenFds[s] = -1;
        g_rt.wakeFds[s] = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (g_rt.wakeFds[s] < 0)
        {
            netkraft_host_shutdown();
            return null;
        }
    }

    if (cfg.backend == NK_HOST_BACKEND_AF_XDP)
    {
        g_rt.xdpQueues = cast(AfXdpQueue*) allocArena(cast(size_t) nq * AfXdpQueue.sizeof,
                g_rt.xdpQueuesBytes, false);
        if (g_rt.xdpQueues is null)
        {
            netkraft_host_shutdown();
            return null;
        }
        AfXdpConfig xcfg;
        xcfg.enableTxMetadata = reqTxCsum;
        xcfg.enableSg = (mtu > 1500);
        foreach (ushort s; 0 .. nq)
            g_rt.xdpQueues[s] = AfXdpQueue.init;
        bool allTxCsum = true;
        foreach (ushort s; 0 .. nq)
        {
            if (!g_rt.xdpQueues[s].open(devName, s, xcfg))
            {
                netkraft_host_shutdown();
                return null;
            }
            if (!g_rt.xdpQueues[s].supportsChecksumOffload())
                allTxCsum = false;
        }
        if (allTxCsum)
        {
            foreach (ushort s; 0 .. nq)
            {
                g_rt.shards[s].stack.config.txChecksumOffload = true;
                if (enableIpv6)
                    g_rt.shards[s].stack6.config.txChecksumOffload = true;
            }
        }
        const(char)* bpfEnv = getenv("NETKRAFT_BPF_OBJ");
        const(char)[] bpfPath = bpfEnv !is null && bpfEnv[0] != '\0'
            ? bpfEnv[0 .. strlen(bpfEnv)] : DEFAULT_XDP_BPF_OBJ;
        if (!g_rt.steer.attach(devName, bpfPath, g_rt.localIpBe, false))
        {
            netkraft_host_shutdown();
            return null;
        }
        g_rt.activeFlags |= NK_HOST_STATS_FLAG_XDP_STEER_ATTACHED;
        if (g_rt.steer.backend() == XdpAttachBackend.libbpfNetlink)
            g_rt.activeFlags |= NK_HOST_STATS_FLAG_XDP_STEER_NETLINK;
        if (cfg.ports !is null && cfg.port_count > 0)
        {
            foreach (i; 0 .. cfg.port_count)
            {
                if (!g_rt.steer.addTcpPort(cfg.ports[i]))
                {
                    g_rt.activeFlags |= NK_HOST_STATS_FLAG_XDP_STEER_ARM_FAILED;
                    fprintf(stderr, "netkraft: failed to arm XDP steer for TCP port %u\n",
                            cast(uint) cfg.ports[i]);
                }
            }
        }
        foreach (ushort s; 0 .. nq)
        {
            if (!g_rt.steer.registerXsk(s, g_rt.xdpQueues[s].xskFd()))
            {
                netkraft_host_shutdown();
                return null;
            }
        }
    }
    else
    {
        g_rt.fdQueues = cast(FdQueue*) allocArena(cast(size_t) nq * FdQueue.sizeof,
                g_rt.fdQueuesBytes, false);
        if (g_rt.fdQueues is null)
        {
            netkraft_host_shutdown();
            return null;
        }
        if (cfg.backend == NK_HOST_BACKEND_LOOPBACK)
        {
            foreach (ushort s; 0 .. nq)
            {
                if (!g_rt.fdDevs[s].openLoopback() || !g_rt.fdQueues[s].init(&g_rt.fdDevs[s], s))
                {
                    netkraft_host_shutdown();
                    return null;
                }
            }
        }
        else if (cfg.backend == NK_HOST_BACKEND_TAP)
        {
            if (!g_rt.fdDevs[0].openTapDevice(devName)
                    || !g_rt.fdQueues[0].init(&g_rt.fdDevs[0], 0))
            {
                netkraft_host_shutdown();
                return null;
            }
        }
        else
        {
            if (!g_rt.fdDevs[0].openRawDevice(devName)
                    || !g_rt.fdQueues[0].init(&g_rt.fdDevs[0], 0))
            {
                netkraft_host_shutdown();
                return null;
            }
        }
    }

    FfmAbiTable ops;
    ops.magic = NK_FFM_MAGIC;
    ops.version_ = NK_FFM_VERSION_6;
    ops.structSize = cast(uint) NK_FFM_V6_SIZE;
    ops.ping = &host_ffm_ping;
    ops.sumBytes = &host_ffm_sum_bytes;
    ops.clockMs = &host_ffm_clock_ms;
    ops.localIp = &host_ffm_local_ip;
    ops.socketTcp = &host_ffm_socket_tcp;
    ops.bind = &host_ffm_bind;
    ops.listen = &host_ffm_listen;
    ops.accept = &host_ffm_accept;
    ops.recv = &host_ffm_recv;
    ops.send = &host_ffm_send;
    ops.close = &host_ffm_close;
    ops.ready = &host_ffm_ready;
    ops.flushTx = &host_ffm_flush_tx;
    ops.pollEvents = &host_ffm_poll_events;
    ops.idleYield = &host_ffm_idle_yield;
    ops.shardCount = &host_ffm_shard_count;
    ops.fdStride = &host_ffm_fd_stride;
    ops.shardListenFd = &host_ffm_shard_listen_fd;
    ops.pollEventsShard = &host_ffm_poll_events_shard;
    ops.waitShard = &host_ffm_wait_shard;
    ops.wakeupShard = &host_ffm_wakeup_shard;
    ops.flushTxShard = &host_ffm_flush_tx_shard;
    ops.shutdownWr = &host_ffm_shutdown_wr;
    ops.connect = &host_ffm_connect;
    ops.soError = &host_ffm_so_error;
    ops.localAddr = &host_ffm_local_addr;
    ops.setReuse = &host_ffm_set_reuse;
    ops.pendingBytes = &host_ffm_pending_bytes;

    if (netkraft_ffm_register(&ops) != 0)
    {
        netkraft_host_shutdown();
        return null;
    }
    netkraft_ffm_publish_env();
    g_rt.running = true;
    openPcapFromEnv();
    openStatsShmFromEnv();
    return netkraft_ffm_get_abi();
}

/// Reads NETKRAFT_* environment variables and calls netkraft_host_init().
export extern (C) const(FfmAbiTable)* netkraft_host_init_from_env() @trusted @nogc nothrow
{
    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 1;

    if (const(char)* b = getenv("NETKRAFT_BACKEND"))
    {
        const(char)[] s = b[0 .. strlen(b)];
        if (s == "loopback")
            cfg.backend = NK_HOST_BACKEND_LOOPBACK;
        else if (s == "tap")
            cfg.backend = NK_HOST_BACKEND_TAP;
        else if (s == "raw")
            cfg.backend = NK_HOST_BACKEND_RAW;
        else if (s == "xdp" || s == "af_xdp")
            cfg.backend = NK_HOST_BACKEND_AF_XDP;
        else
            return null;
    }

    cfg.dev_name = getenv("NETKRAFT_DEV");

    ubyte[4] tmp4;
    if (const(char)* s = getenv("NETKRAFT_IP"))
    {
        if (!parseEnvIpv4(s[0 .. strlen(s)], tmp4))
            return null;
        cfg.ip_be = ipv4ToBe(tmp4);
    }
    if (const(char)* s = getenv("NETKRAFT_MASK"))
    {
        if (!parseEnvIpv4(s[0 .. strlen(s)], tmp4))
            return null;
        cfg.netmask_be = ipv4ToBe(tmp4);
    }
    if (const(char)* s = getenv("NETKRAFT_GW"))
    {
        if (!parseEnvIpv4(s[0 .. strlen(s)], tmp4))
            return null;
        cfg.gw_be = ipv4ToBe(tmp4);
    }
    if (const(char)* s = getenv("NETKRAFT_MAC"))
    {
        if (!parseEnvMac(s[0 .. strlen(s)], cfg.mac))
            return null;
        cfg.has_mac = 1;
    }
    if (const(char)* s = getenv("NETKRAFT_QUEUES"))
    {
        uint v;
        if (!parseEnvUint(s[0 .. strlen(s)], v) || v == 0 || v > HOST_MAX_SHARDS)
            return null;
        cfg.queues = cast(ushort) v;
    }
    if (const(char)* s = getenv("NETKRAFT_SPIN_US"))
    {
        uint v;
        if (!parseEnvUint(s[0 .. strlen(s)], v))
            return null;
        cfg.spin_us = v;
    }
    if (const(char)* s = getenv("NETKRAFT_RING_KB"))
    {
        uint kb;
        if (!parseEnvUint(s[0 .. strlen(s)], kb) || kb < 4 || kb > 4096 || (kb & (kb - 1)) != 0)
            return null;
        cfg.ring_bytes = kb * 1024u;
    }

    ushort[64] ports;
    uint portCount = 0;
    if (const(char)* s = getenv("NETKRAFT_PORTS"))
    {
        if (!parseEnvPorts(s[0 .. strlen(s)], ports[], portCount))
            return null;
        cfg.ports = ports.ptr;
        cfg.port_count = portCount;
    }

    return netkraft_host_init(&cfg);
}

/// Stops all shards, detaches XDP, closes descriptors, and unmaps arenas.
/// Safe to call more than once.
export extern (C) int netkraft_host_shutdown() @trusted @nogc nothrow
{
    if (g_rt.statsMap !is null)
        publishStatsSnapshot();
    g_rt.running = false;
    g_rt.pcapActive = false;
    g_rt.pcap.close();
    closeStatsShm();
    atomicStore!(MemoryOrder.rel)(g_rt.shardsReady, 0u);
    netkraft_ffm_unregister();

    g_rt.steer.detach();
    g_rt.netlinkSync.close();
    g_rt.netlinkActive = false;

    if (g_rt.xdpQueues !is null)
    {
        foreach (s; 0 .. g_rt.activeShards)
            g_rt.xdpQueues[s].close();
        freeArena(g_rt.xdpQueues, g_rt.xdpQueuesBytes);
        g_rt.xdpQueues = null;
    }

    foreach (s; 0 .. HOST_MAX_SHARDS)
    {
        g_rt.fdDevs[s].close();
        if (g_rt.wakeFds[s] >= 0)
        {
            close(g_rt.wakeFds[s]);
            g_rt.wakeFds[s] = -1;
        }
        atomicStore!(MemoryOrder.raw)(g_rt.wakeFlags[s], 0u);
        atomicStore!(MemoryOrder.raw)(g_rt.sleepingFlags[s], 0u);
        g_rt.listenFds[s] = -1;
    }

    if (g_rt.fdQueues !is null)
    {
        freeArena(g_rt.fdQueues, g_rt.fdQueuesBytes);
        g_rt.fdQueues = null;
    }
    if (g_rt.shards !is null)
    {
        freeArena(g_rt.shards, g_rt.shardsBytes);
        g_rt.shards = null;
    }
    foreach (s; 0 .. HOST_MAX_SHARDS)
    {
        if (g_rt.txArenas[s]!is null)
        {
            freeArena(g_rt.txArenas[s], g_rt.txArenaBytes[s]);
            g_rt.txArenas[s] = null;
        }
        if (g_rt.rxArenas[s]!is null)
        {
            freeArena(g_rt.rxArenas[s], g_rt.rxArenaBytes[s]);
            g_rt.rxArenas[s] = null;
        }
    }
    g_rt.activeRingBytes = 0;

    g_rt.activeShards = 0;
    g_rt.localIpBe = 0;
    g_rt.spinUs = 0;
    g_rt.backend = 0;
    return 0;
}

// ---------------------------------------------------------------------------
// Telemetry ABI and seqlock-guarded shared-memory stats snapshot
// ---------------------------------------------------------------------------

private ulong loadRelaxedU64(ref const ulong v) @trusted @nogc nothrow
{
    return atomicLoad!(MemoryOrder.raw)(*cast(shared const(ulong)*)&v);
}

private void fillStatsInto(NetkraftHostStats* dst) @trusted @nogc nothrow
{
    dst.magic = NK_HOST_STATS_MAGIC;
    dst.version_ = NK_HOST_STATS_VERSION;
    dst.struct_size = cast(uint) NetkraftHostStats.sizeof;
    dst.pid = cast(ulong) getpid();
    dst.uptime_ms = g_rt.running ? rtClockMs() : 0;
    dst.backend = g_rt.backend;
    dst.active_shards = g_rt.activeShards;
    dst.ring_bytes = cast(uint) g_rt.activeRingBytes;
    dst.mtu = g_rt.activeMtu;
    dst.cc_algo = g_rt.activeCcAlgo;
    dst.flags = g_rt.activeFlags;
    immutable size_t n = g_rt.activeShards <= NK_HOST_STATS_MAX_SHARDS
        ? g_rt.activeShards : NK_HOST_STATS_MAX_SHARDS;
    foreach (s; 0 .. n)
    {
        auto ds = &dst.shards[s];
        if (g_rt.shards !is null)
        {
            ds.rx_frames = loadRelaxedU64(g_rt.shards[s].stats.rxFrames);
            ds.tx_frames = loadRelaxedU64(g_rt.shards[s].stats.txFrames);
            ds.rx_missteered = loadRelaxedU64(g_rt.shards[s].stats.rxMissteered);
            ds.timer_firings = loadRelaxedU64(g_rt.shards[s].stats.timerFirings);
            ds.wake_events = loadRelaxedU64(g_rt.shards[s].stats.wakeEvents);
            ds.active_tcp = cast(uint) g_rt.shards[s].activeTcpCount();
            ds.active_udp = cast(uint) g_rt.shards[s].activeUdpCount();
            ds.time_wait = cast(uint) g_rt.shards[s].timeWaitCount();
            ds.tx_csum_offload = g_rt.shards[s].stack.config.txChecksumOffload ? 1u : 0u;
        }
        if (g_rt.backend == NK_HOST_BACKEND_AF_XDP && g_rt.xdpQueues !is null)
        {
            ds.rx_pending = cast(uint) g_rt.xdpQueues[s].rxPending();
            ds.tx_pending = cast(uint) g_rt.xdpQueues[s].txPending();
            ds.free_umem_frames = g_rt.xdpQueues[s].freeFrameCount();
            ds.zero_copy = g_rt.xdpQueues[s].isZeroCopy() ? 1u : 0u;
            XdpStatistics xst;
            // v1 80 B shard stats ABI saturates u64 kernel XDP counters at uint.max (no wrap).
            if (g_rt.xdpQueues[s].readStatistics(xst))
            {
                ds.xdp_tx_invalid_descs = xst.tx_invalid_descs > uint.max
                    ? uint.max : cast(uint) xst.tx_invalid_descs;
                ds.xdp_rx_ring_full = xst.rx_ring_full > uint.max ? uint.max
                    : cast(uint) xst.rx_ring_full;
            }
            else
            {
                ds.xdp_tx_invalid_descs = 0;
                ds.xdp_rx_ring_full = 0;
            }
        }
        else if (g_rt.fdQueues !is null)
        {
            ds.rx_pending = cast(uint) g_rt.fdQueues[s].rxPending();
            ds.tx_pending = cast(uint) g_rt.fdQueues[s].txPending();
            ds.free_umem_frames = 0;
            ds.zero_copy = 0;
            ds.xdp_tx_invalid_descs = 0;
            ds.xdp_rx_ring_full = 0;
        }
        else
        {
            ds.xdp_tx_invalid_descs = 0;
            ds.xdp_rx_ring_full = 0;
        }
    }
    foreach (s; n .. NK_HOST_STATS_MAX_SHARDS)
        dst.shards[s] = NetkraftShardStats.init;
}

private void publishStatsSnapshot() @trusted @nogc nothrow
{
    if (g_rt.statsMap is null)
        return;
    immutable ulong oddSeq = atomicLoad!(MemoryOrder.raw)(g_rt.statsSeq) + 1;
    atomicStore!(MemoryOrder.rel)(*cast(shared ulong*)&g_rt.statsMap.seq, oddSeq);
    atomicFence();
    fillStatsInto(g_rt.statsMap);
    atomicFence();
    immutable ulong evenSeq = oddSeq + 1;
    atomicStore!(MemoryOrder.rel)(g_rt.statsSeq, evenSeq);
    atomicStore!(MemoryOrder.rel)(*cast(shared ulong*)&g_rt.statsMap.seq, evenSeq);
}

private void openPcapFromEnv() @trusted @nogc nothrow
{
    const(char)* p = getenv("NETKRAFT_PCAP");
    if (p is null || p[0] == '\0')
        return;
    uint snap = PCAP_DEFAULT_SNAPLEN;
    if (const(char)* s = getenv("NETKRAFT_PCAP_SNAPLEN"))
    {
        uint v;
        if (parseEnvUint(s[0 .. strlen(s)], v) && v >= 64)
            snap = v;
    }
    ulong maxBytes = PCAP_DEFAULT_MAX_BYTES;
    if (const(char)* m = getenv("NETKRAFT_PCAP_MAX_MB"))
    {
        uint v;
        if (parseEnvUint(m[0 .. strlen(m)], v) && v > 0)
            maxBytes = cast(ulong) v * 1024UL * 1024UL;
    }
    if (g_rt.pcap.open(p[0 .. strlen(p)], snap, maxBytes))
    {
        g_rt.pcapActive = true;
        foreach (s; 0 .. g_rt.activeShards)
        {
            g_rt.shards[s].txTapFn = &txPcapTap;
            g_rt.shards[s].txTapCtx = null;
        }
    }
}

private void openStatsShmFromEnv() @trusted @nogc nothrow
{
    const(char)* p = getenv("NETKRAFT_STATS_PATH");
    if (p is null || p[0] == '\0')
        return;
    immutable size_t plen = strlen(p);
    if (plen >= g_rt.statsPath.length)
        return;
    immutable int fd = open(p, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0x1A4); // 0644
    if (fd < 0)
        return;
    immutable size_t mapLen = PAGE_SIZE;
    if (ftruncate(fd, cast(long) mapLen) != 0)
    {
        close(fd);
        unlink(p);
        return;
    }
    void* m = mmap(null, mapLen, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED)
    {
        close(fd);
        unlink(p);
        return;
    }
    g_rt.statsFd = fd;
    g_rt.statsMap = cast(NetkraftHostStats*) m;
    g_rt.statsMapBytes = mapLen;
    g_rt.statsPath[0 .. plen] = p[0 .. plen];
    g_rt.statsPath[plen] = '\0';
    g_rt.statsPathLen = plen;
    atomicStore!(MemoryOrder.raw)(g_rt.statsSeq, 0UL);
    atomicStore!(MemoryOrder.rel)(g_rt.nextStatsPubNs, 0UL);
    publishStatsSnapshot();
}

private void closeStatsShm() @trusted @nogc nothrow
{
    if (g_rt.statsMap !is null && g_rt.statsMapBytes > 0)
    {
        munmap(g_rt.statsMap, g_rt.statsMapBytes);
        g_rt.statsMap = null;
        g_rt.statsMapBytes = 0;
    }
    if (g_rt.statsFd >= 0)
    {
        close(g_rt.statsFd);
        g_rt.statsFd = -1;
    }
    if (g_rt.statsPathLen > 0)
    {
        unlink(g_rt.statsPath.ptr);
        g_rt.statsPathLen = 0;
        g_rt.statsPath[0] = '\0';
    }
}

/// Copies a consistent snapshot of runtime and per-shard counters into *outStats.
export extern (C) int netkraft_host_get_stats(NetkraftHostStats* outStats) @trusted @nogc nothrow
{
    if (!g_rt.running || outStats is null)
        return -1;
    fillStatsInto(outStats);
    outStats.seq = atomicLoad!(MemoryOrder.acq)(g_rt.statsSeq);
    return 0;
}

// ---------------------------------------------------------------------------
// Minimal @nogc env parsers
// ---------------------------------------------------------------------------

private bool parseEnvUint(const(char)[] s, out uint val) pure
{
    val = 0;
    if (s.length == 0)
        return false;
    foreach (c; s)
    {
        if (c < '0' || c > '9')
            return false;
        immutable uint d = cast(uint)(c - '0');
        if (val > (uint.max - d) / 10)
            return false;
        val = val * 10 + d;
    }
    return true;
}

private bool parseEnvIpv4(const(char)[] s, out ubyte[4] ip) pure
{
    size_t i = 0;
    foreach (o; 0 .. 4)
    {
        uint v = 0;
        size_t digits = 0;
        while (i < s.length && s[i] >= '0' && s[i] <= '9')
        {
            v = v * 10 + cast(uint)(s[i] - '0');
            digits += 1;
            i += 1;
            if (v > 255 || digits > 3)
                return false;
        }
        if (digits == 0)
            return false;
        ip[o] = cast(ubyte) v;
        if (o < 3)
        {
            if (i >= s.length || s[i] != '.')
                return false;
            i += 1;
        }
    }
    return i == s.length;
}

private bool parseEnvMac(const(char)[] s, out ubyte[6] mac) pure
{
    if (s.length != 17)
        return false;
    foreach (k; 0 .. 6)
    {
        int hi = hexDigit(s[3 * k]);
        int lo = hexDigit(s[3 * k + 1]);
        if (hi < 0 || lo < 0 || (k < 5 && s[3 * k + 2] != ':'))
            return false;
        mac[k] = cast(ubyte)((hi << 4) | lo);
    }
    return true;
}

private int hexDigit(char c) pure
{
    if (c >= '0' && c <= '9')
        return cast(int)(c - '0');
    if (c >= 'a' && c <= 'f')
        return cast(int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F')
        return cast(int)(c - 'A' + 10);
    return -1;
}

private bool parseEnvIpv6(const(char)[] s, out ubyte[16] ip) pure
{
    ip = (ubyte[16]).init;
    if (s.length < 2 || s.length > 45)
        return false;
    ushort[8] head;
    ushort[8] tail;
    size_t nh = 0;
    size_t nt = 0;
    bool seenDouble = false;
    size_t i = 0;
    while (i < s.length)
    {
        if (s[i] == ':')
        {
            if (i + 1 < s.length && s[i + 1] == ':')
            {
                if (seenDouble)
                    return false;
                seenDouble = true;
                i += 2;
                continue;
            }
            if (i == 0)
                return false;
            i += 1;
            continue;
        }
        uint val = 0;
        size_t digits = 0;
        while (i < s.length && s[i] != ':')
        {
            int d = hexDigit(s[i]);
            if (d < 0 || digits >= 4)
                return false;
            val = (val << 4) | cast(uint) d;
            digits += 1;
            i += 1;
        }
        if (digits == 0)
            return false;
        if (!seenDouble)
        {
            if (nh >= 8)
                return false;
            head[nh++] = cast(ushort) val;
        }
        else
        {
            if (nt >= 8)
                return false;
            tail[nt++] = cast(ushort) val;
        }
    }
    if (seenDouble)
    {
        if (nh + nt > 7)
            return false;
        foreach (k; 0 .. nh)
        {
            ip[k * 2] = cast(ubyte)(head[k] >> 8);
            ip[k * 2 + 1] = cast(ubyte)(head[k] & 0xFF);
        }
        immutable size_t tailStart = 8 - nt;
        foreach (k; 0 .. nt)
        {
            ip[(tailStart + k) * 2] = cast(ubyte)(tail[k] >> 8);
            ip[(tailStart + k) * 2 + 1] = cast(ubyte)(tail[k] & 0xFF);
        }
    }
    else
    {
        if (nh != 8)
            return false;
        foreach (k; 0 .. 8)
        {
            ip[k * 2] = cast(ubyte)(head[k] >> 8);
            ip[k * 2 + 1] = cast(ubyte)(head[k] & 0xFF);
        }
    }
    return true;
}

private bool parseEnvPorts(const(char)[] s, ushort[] outPorts, out uint count) pure
{
    count = 0;
    size_t i = 0;
    while (i < s.length)
    {
        while (i < s.length && (s[i] == ',' || s[i] == ' '))
            i += 1;
        if (i >= s.length)
            break;
        size_t start = i;
        while (i < s.length && s[i] != ',' && s[i] != ' ')
            i += 1;
        uint p = 0;
        if (!parseEnvUint(s[start .. i], p) || p == 0 || p > 65535)
            return false;
        if (count >= outPorts.length)
            return false;
        outPorts[count] = cast(ushort) p;
        count += 1;
    }
    return true;
}

@("HostShardRuntime: host_ffm_listen accepts extra listeners and replicates them to every shard")
@trusted unittest
{
    netkraft_host_shutdown();

    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 2;

    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    scope (exit)
        netkraft_host_shutdown();

    immutable int lfdA = abi.socketTcp();
    assert(lfdA >= 0);
    assert(abi.bind(lfdA, 0, 4210) == 0);
    assert(abi.listen(lfdA, 16) == 0);
    immutable int replicaA = g_rt.listenFds[1];
    assert(replicaA >= HostFfmOps.FD_STRIDE);

    // A second listener joins instead of answering -EBUSY (ticket
    // ddc7bebc9c), and it does not move the shard_listen_fd registry.
    immutable int lfdB = abi.socketTcp();
    assert(lfdB >= 0);
    assert(abi.bind(lfdB, 0, 4211) == 0);
    assert(abi.listen(lfdB, 16) == 0);
    assert(g_rt.listenFds[1] == replicaA);

    // Shard 1 must own exactly one LISTEN replica of port 4211, so
    // flows that RSS lands on queue 1 complete the handshake locally.
    int replicasB = 0;
    foreach (int idx; 0 .. HostFfmOps.FD_STRIDE)
    {
        TcpState st;
        immutable int fd = HostFfmOps.FD_STRIDE + idx;
        if (g_rt.shards[1].table.stateOf(fd, st) && st == TcpState.LISTEN
                && g_rt.shards[1].table.localPortOf(fd) == 4211)
            replicasB += 1;
    }
    assert(replicasB == 1);

    // Re-listen(2) on a tracked listener updates the backlog, like
    // Linux, instead of answering -EBUSY.
    assert(abi.listen(lfdA, 32) == 0);
    assert(abi.listen(lfdB, 32) == 0);
}

@("HostShardRuntime: host_ffm_listen replicates exact IPv6 local address to secondary shards")
@trusted unittest
{
    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 2;
    cfg.flags = NK_HOST_FLAG_ENABLE_IPV6;

    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    scope (exit)
        netkraft_host_shutdown();

    immutable int lfd = abi.socketTcp();
    assert(lfd >= 0);
    static immutable ubyte[16] exactIp6 = [
        0xFD, 0x00, 0x00, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02
    ];
    assert(HostFfmOps.bindV6(g_rt.shards[0], lfd, exactIp6, 4000) == 0);
    assert(host_ffm_listen(lfd, 16) == 0);

    immutable int s1Fd = g_rt.listenFds[1];
    assert(s1Fd >= HostFfmOps.FD_STRIDE);
    ubyte[16] gotIp6;
    ushort gotPort = 0;
    assert(g_rt.shards[1].table.localOfV6(s1Fd, gotIp6, gotPort));
    assert(gotIp6 == exactIp6);
    assert(gotPort == 4000);
}

/// Counts the LISTEN slots on one shard that own a local port.
private int listenSlotsOnPort(int shard, ushort port) @trusted
{
    int n = 0;
    immutable int base = shard * HostFfmOps.FD_STRIDE;
    foreach (int idx; 0 .. HostFfmOps.FD_STRIDE)
    {
        TcpState st;
        immutable int fd = base + idx;
        if (g_rt.shards[shard].table.stateOf(fd, st) && st == TcpState.LISTEN
                && g_rt.shards[shard].table.localPortOf(fd) == port)
            n += 1;
    }
    return n;
}

@("HostShardRuntime: closing a listener closes its replicas and frees the port")
@trusted unittest
{
    // Ticket f51d0f4df6: the replica LISTEN sockets an open listener
    // gained on the secondary shards used to outlive it. The closed
    // listener's port stayed owned, and listener churn accumulated
    // LISTEN slots with their backlog memory. Close now propagates.
    netkraft_host_shutdown();

    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 2;

    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    scope (exit)
        netkraft_host_shutdown();

    immutable int lfdA = abi.socketTcp();
    assert(lfdA >= 0);
    assert(abi.bind(lfdA, 0, 4212) == 0);
    assert(abi.listen(lfdA, 16) == 0);
    immutable int replicaA = g_rt.listenFds[1];
    assert(replicaA >= HostFfmOps.FD_STRIDE);
    assert(listenSlotsOnPort(1, 4212) == 1);

    // Closing the first listener closes its tracked replica, clears
    // the registry, and frees the port everywhere.
    assert(abi.close(lfdA) == 0);
    TcpState st;
    assert(!g_rt.shards[1].table.stateOf(replicaA, st) || st != TcpState.LISTEN);
    assert(listenSlotsOnPort(1, 4212) == 0);
    assert(g_rt.listenFds[0] == -1 && g_rt.listenFds[1] == -1);
    assert(abi.shardListenFd(0) == -1);

    // The port is free: a fresh listener on it opens and replicates.
    // The registry stays empty: shardsReady marks the runtime as
    // post-first-listen, so this socket joins on the untracked
    // listenExtra path (ticket ddc7bebc9c).
    immutable int lfdC = abi.socketTcp();
    assert(lfdC >= 0);
    assert(abi.bind(lfdC, 0, 4212) == 0);
    assert(abi.listen(lfdC, 16) == 0);
    assert(listenSlotsOnPort(1, 4212) == 1);

    // A second untracked listener replicates too (ticket ddc7bebc9c).
    immutable int lfdD = abi.socketTcp();
    assert(lfdD >= 0);
    assert(abi.bind(lfdD, 0, 4213) == 0);
    assert(abi.listen(lfdD, 16) == 0);
    assert(listenSlotsOnPort(1, 4213) == 1);

    // Closing it finds its replica by the endpoint match, closes it,
    // and leaves the other listener's replica alone.
    assert(abi.close(lfdD) == 0);
    assert(listenSlotsOnPort(1, 4213) == 0);
    assert(listenSlotsOnPort(1, 4212) == 1);

    // Rebind after close works on the freed port with the replica gone.
    immutable int lfdE = abi.socketTcp();
    assert(lfdE >= 0);
    assert(abi.bind(lfdE, 0, 4213) == 0);
    assert(abi.listen(lfdE, 16) == 0);
    assert(listenSlotsOnPort(1, 4213) == 1);
}

@("HostShardRuntime: closing a first listener with no replicas leaves the runtime usable")
@trusted unittest
{
    // The single-queue runtime has no replicas. The propagation must
    // be a no-op there, and the registry must still clear.
    netkraft_host_shutdown();

    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 1;

    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    scope (exit)
        netkraft_host_shutdown();

    immutable int lfd = abi.socketTcp();
    assert(lfd >= 0);
    assert(abi.bind(lfd, 0, 4214) == 0);
    assert(abi.listen(lfd, 16) == 0);
    assert(g_rt.listenFds[0] == lfd);

    assert(abi.close(lfd) == 0);
    assert(g_rt.listenFds[0] == -1);

    immutable int again = abi.socketTcp();
    assert(again >= 0);
    assert(abi.bind(again, 0, 4214) == 0);
    assert(abi.listen(again, 16) == 0);
}
