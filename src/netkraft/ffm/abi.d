/// NetKraft Foreign Function & Memory (FFM) direct socket bridge.
///
/// Maps SocketError to negative POSIX errno values and wraps a SocketShardT
/// plus a duck-typed netdev queue so runtimes can serve Java 25 FFM (or any
/// direct FFI caller) without POSIX socket or epoll layers.
module netkraft.ffm.abi;

import netkraft.meta.config : SocketLimits;
import netkraft.net.ipv6.route : isZeroIp6;
import netkraft.posix.shard : SocketShardT;
import netkraft.posix.socket : SocketError, SocketType;

@safe @nogc nothrow:

/// Magic value "NKFFM001" stored at offset 0 of FfmAbiTable.
enum ulong NK_FFM_MAGIC = 0x4E4B46464D303031UL;

/// ABI version constants.
enum uint NK_FFM_VERSION_1 = 1u;
enum uint NK_FFM_VERSION_2 = 2u;
enum uint NK_FFM_VERSION_3 = 3u;
enum uint NK_FFM_VERSION_4 = 4u;
enum uint NK_FFM_VERSION_5 = 5u;
enum uint NK_FFM_VERSION_6 = 6u;
enum uint NK_FFM_VERSION_7 = 7u;
enum uint NK_FFM_VERSION = NK_FFM_VERSION_7;

/// Expected struct sizes in bytes on 64-bit targets.
enum size_t NK_FFM_V1_SIZE = 16 + 16 * (void*).sizeof;
enum size_t NK_FFM_V2_SIZE = 16 + 20 * (void*).sizeof;
enum size_t NK_FFM_V3_SIZE = 16 + 22 * (void*).sizeof;
enum size_t NK_FFM_V4_SIZE = 16 + 24 * (void*).sizeof;
enum size_t NK_FFM_V5_SIZE = 16 + 28 * (void*).sizeof;
enum size_t NK_FFM_V6_SIZE = 16 + 29 * (void*).sizeof;
enum size_t NK_FFM_V7_SIZE = 16 + 31 * (void*).sizeof;

/// Readiness bitmask constants shared with Java NetKraftFfm.
enum int NK_FFM_READY_READABLE = 1;
enum int NK_FFM_READY_WRITABLE = 2;
enum int NK_FFM_READY_ERROR = 4;

/// Binary-compatible D mirror of `struct netkraft_ffm_abi` in ffm_abi.h.
extern (C) struct FfmAbiTable
{
    ulong magic;
    uint version_;
    uint structSize;

    extern (C) long function(long, long) @nogc nothrow ping;
    extern (C) long function(const(ubyte)*, size_t) @nogc nothrow sumBytes;
    extern (C) long function() @nogc nothrow clockMs;
    extern (C) int function() @nogc nothrow activate;
    extern (C) uint function() @nogc nothrow localIp;
    extern (C) int function() @nogc nothrow socketTcp;
    extern (C) int function(int, uint, int) @nogc nothrow bind;
    extern (C) int function(int, int) @nogc nothrow listen;
    extern (C) int function(int, uint*, int*) @nogc nothrow accept;
    extern (C) long function(int, ubyte*, size_t) @nogc nothrow recv;
    extern (C) long function(int, const(ubyte)*, size_t, int) @nogc nothrow send;
    extern (C) int function(int) @nogc nothrow close;
    extern (C) int function(int) @nogc nothrow ready;
    extern (C) int function() @nogc nothrow flushTx;
    extern (C) int function(int*, int) @nogc nothrow pollEvents;
    extern (C) int function() @nogc nothrow idleYield;
    extern (C) int function() @nogc nothrow shardCount;
    extern (C) int function() @nogc nothrow fdStride;
    /// Per-shard listener socket of the first listener (slot 18). The
    /// runtime supports many listeners. Each replicates to every shard,
    /// and replicas of later listeners report readiness through the
    /// pollEventsShard wake events. accept routes each fd to its shard.
    extern (C) int function(int) @nogc nothrow shardListenFd;
    extern (C) int function(int, int*, int) @nogc nothrow pollEventsShard;
    extern (C) int function(int, long) @nogc nothrow waitShard;
    extern (C) int function(int) @nogc nothrow wakeupShard;
    extern (C) int function(int) @nogc nothrow flushTxShard;
    extern (C) int function(int) @nogc nothrow shutdownWr;
    extern (C) int function(int, uint, int) @nogc nothrow connect;
    extern (C) int function(int) @nogc nothrow soError;
    extern (C) int function(int, uint*, int*) @nogc nothrow localAddr;
    extern (C) int function(int, int) @nogc nothrow setReuse;
    extern (C) long function(int) @nogc nothrow pendingBytes;
    /// Dials a true IPv6 peer (v7 slot 29). The family is the slot
    /// itself: ip6 carries the 16-byte wire-order address. The v4
    /// connect slot above stays byte-exact for v1-v6 consumers.
    extern (C) int function(int, const(ubyte)*, int) @nogc nothrow connect6;
    /// Writes the socket's local endpoint in IPv6 form (v7 slot 30):
    /// the 16-byte wire-order address and the host-order port.
    extern (C) int function(int, ubyte*, int*) @nogc nothrow localAddr6;
}

static assert(FfmAbiTable.sizeof == NK_FFM_V7_SIZE,
        "FfmAbiTable size must match struct netkraft_ffm_abi in ffm_abi.h");
static assert(FfmAbiTable.magic.offsetof == 0);
static assert(FfmAbiTable.version_.offsetof == 8);
static assert(FfmAbiTable.structSize.offsetof == 12);
static assert(FfmAbiTable.ping.offsetof == 16);
static assert(FfmAbiTable.pollEventsShard.offsetof == 16 + 19 * (void*).sizeof);
static assert(FfmAbiTable.waitShard.offsetof == 16 + 20 * (void*).sizeof);
static assert(FfmAbiTable.wakeupShard.offsetof == 16 + 21 * (void*).sizeof);
static assert(FfmAbiTable.flushTxShard.offsetof == 16 + 22 * (void*).sizeof);
static assert(FfmAbiTable.shutdownWr.offsetof == 16 + 23 * (void*).sizeof);
static assert(FfmAbiTable.connect.offsetof == 16 + 24 * (void*).sizeof);
static assert(FfmAbiTable.soError.offsetof == 16 + 25 * (void*).sizeof);
static assert(FfmAbiTable.localAddr.offsetof == 16 + 26 * (void*).sizeof);
static assert(FfmAbiTable.setReuse.offsetof == 16 + 27 * (void*).sizeof);
static assert(FfmAbiTable.pendingBytes.offsetof == 16 + 28 * (void*).sizeof);
static assert(FfmAbiTable.connect6.offsetof == 16 + 29 * (void*).sizeof);
static assert(FfmAbiTable.localAddr6.offsetof == 16 + 30 * (void*).sizeof);

/// Maps a NetKraft SocketError to a negative Linux errno code.
int mapFfmSocketError(SocketError err) pure
{
    final switch (err)
    {
    case SocketError.ok:
        return 0;
    case SocketError.wouldBlock:
        return -11; // -EAGAIN
    case SocketError.closed:
        return -32; // -EPIPE
    case SocketError.connRefused:
        return -111; // -ECONNREFUSED
    case SocketError.timeout:
        return -110; // -ETIMEDOUT
    case SocketError.invalid:
        return -22; // -EINVAL
    case SocketError.full:
        return -12; // -ENOMEM
    case SocketError.messageTooBig:
        return -90; // -EMSGSIZE
    case SocketError.addrInUse:
        return -98; // -EADDRINUSE
    case SocketError.connReset:
        return -104; // -ECONNRESET
    }
}

/// Converts a 4-byte IPv4 address into a big-endian uint.
uint ipv4ToBe(const ref ubyte[4] ip) pure
{
    return (cast(uint) ip[0] << 24) | (cast(uint) ip[1] << 16) | (
            cast(uint) ip[2] << 8) | cast(uint) ip[3];
}

/// Converts a big-endian uint into a 4-byte IPv4 address.
ubyte[4] beToIpv4(uint ipBe) pure
{
    return [
        cast(ubyte)(ipBe >> 24), cast(ubyte)(ipBe >> 16), cast(ubyte)(ipBe >> 8),
        cast(ubyte) ipBe,
    ];
}

/// Reusable single-shard FFM socket operations over SocketShardT!L.
///
/// Callers pass the shard, the queue (for TX staging/flushing), and the
/// monotonic millisecond timestamp. Zero heap allocation, zero locks.
struct FfmShardOpsT(SocketLimits L)
{
@safe @nogc nothrow:

    /// Descriptor stride owned by one shard (maxUdp + maxTcp).
    enum int FD_STRIDE = cast(int)(L.maxUdp + L.maxTcp);

    /// Creates a new TCP socket on shard. Returns fd >= 0 or -EMFILE (-24).
    static int socketTcp(ref SocketShardT!L shard)
    {
        immutable int fd = shard.table.socket(SocketType.stream);
        return fd >= 0 ? fd : -24;
    }

    /// Creates a dual-stack AF_INET6 TCP socket (IPV6_V6ONLY = false).
    static int socketTcpV6(ref SocketShardT!L shard)
    {
        immutable int fd = shard.table.socketV6(SocketType.stream);
        return fd >= 0 ? fd : -24;
    }

    /// Binds fd to big-endian ipBe and host-order port.
    static int bind(ref SocketShardT!L shard, int fd, uint ipBe, int port)
    {
        if (port < 0 || port > 65535)
            return -22;
        immutable ubyte[4] ip = beToIpv4(ipBe);
        return mapFfmSocketError(shard.table.bind(fd, ip, cast(ushort) port));
    }

    /// Binds a dual-stack AF_INET6 socket to exact address ip6 and port.
    static int bindV6(ref SocketShardT!L shard, int fd, const ref ubyte[16] ip6, int port)
    {
        if (port < 0 || port > 65535)
            return -22;
        return mapFfmSocketError(shard.table.bindV6(fd, ip6, cast(ushort) port));
    }

    /// Binds a dual-stack AF_INET6 socket to wildcard :: and port.
    static int bindV6Any(ref SocketShardT!L shard, int fd, int port)
    {
        if (port < 0 || port > 65535)
            return -22;
        ubyte[16] zero6;
        return mapFfmSocketError(shard.table.bindV6(fd, zero6, cast(ushort) port));
    }

    /// Marks fd as a passive listener with backlog.
    static int listen(ref SocketShardT!L shard, int fd, int backlog)
    {
        return mapFfmSocketError(shard.table.listen(fd, backlog));
    }

    /// Accepts one pending connection on fd and writes peer IP/port.
    static int accept(ref SocketShardT!L shard, int fd, uint* peerIpBeOut, int* peerPortOut) @trusted
    {
        int newFd = -1;
        ubyte[4] peerIp;
        ushort peerPort = 0;
        immutable SocketError err = shard.table.accept(fd, newFd, peerIp, peerPort);
        if (err != SocketError.ok)
            return mapFfmSocketError(err);
        if (peerIpBeOut !is null)
            *peerIpBeOut = ipv4ToBe(peerIp);
        if (peerPortOut !is null)
            *peerPortOut = cast(int) peerPort;
        return newFd;
    }

    /// Reads up to len bytes from fd into buf. Returns bytes read or -errno.
    static long recv(ref SocketShardT!L shard, int fd, ubyte* buf, size_t len) @trusted
    {
        if (len > cast(size_t) long.max)
            return -22;
        if (buf is null && len > 0)
            return -22;
        size_t n = 0;
        ubyte[] slice = len > 0 ? buf[0 .. len] : null;
        immutable SocketError err = shard.table.recv(fd, slice, n);
        if (err != SocketError.ok)
            return cast(long) mapFfmSocketError(err);
        return cast(long) n;
    }

    /// Writes up to len bytes to fd and stages any produced TX frame on queue.
    static long send(Q)(ref SocketShardT!L shard, ref Q queue, int fd,
            const(ubyte)* data, size_t len, ulong nowMs, int flushNow) @trusted
    {
        if (len > cast(size_t) long.max)
            return -22;
        if (data is null && len > 0)
            return -22;
        if (shard.txHoldLen > 0)
        {
            queue.flushAllTx();
            if (!shard.retryHeldTx(queue))
                return -11;
        }
        size_t written = 0;
        size_t txLen = 0;
        const(ubyte)[] slice = len > 0 ? data[0 .. len] : null;
        immutable SocketError err = shard.table.send(fd, slice, nowMs,
                shard.txBuf[], written, txLen);
        if (err != SocketError.ok)
            return cast(long) mapFfmSocketError(err);
        if (txLen > 0)
            shard.stageTxOrHold(queue, txLen);
        if (shard.txHoldLen == 0)
            shard.drainPendingTx(queue, nowMs, 64);
        if ((flushNow != 0 && queue.txPending() > 0) || queue.txPending() >= 16)
            queue.flushAllTx();
        return cast(long) written;
    }

    /// Closes fd and stages any FIN/RST frame on queue.
    static int close(Q)(ref SocketShardT!L shard, ref Q queue, int fd, ulong nowMs) @trusted
    {
        if (shard.txHoldLen > 0)
        {
            queue.flushAllTx();
            shard.retryHeldTx(queue);
        }
        size_t txLen = 0;
        immutable SocketError err = shard.table.close(fd, nowMs, shard.txBuf[], txLen);
        if (txLen > 0)
            shard.stageTxOrHold(queue, txLen);
        if (queue.txPending() > 0)
            queue.flushAllTx();
        return mapFfmSocketError(err);
    }

    /// Sends FIN on fd (SHUT_WR) while keeping reads open until close().
    static int shutdownWr(Q)(ref SocketShardT!L shard, ref Q queue, int fd, ulong nowMs) @trusted
    {
        if (shard.txHoldLen > 0)
        {
            queue.flushAllTx();
            if (!shard.retryHeldTx(queue))
                return -11;
        }
        size_t txLen = 0;
        immutable SocketError err = shard.table.shutdownWrite(fd, nowMs, shard.txBuf[], txLen);
        if (txLen > 0)
            shard.stageTxOrHold(queue, txLen);
        if (queue.txPending() > 0)
            queue.flushAllTx();
        return mapFfmSocketError(err);
    }

    /// Returns the current readiness bitmask for fd.
    static int ready(ref SocketShardT!L shard, int fd)
    {
        return cast(int) shard.table.ready(fd);
    }

    /// Reports the pending receive-queue byte count for fd (v6 slot
    /// 28), the value FIONREAD answers with on Linux. TCP reports the
    /// bytes staged in its receive ring. UDP reports 0: the ABI
    /// exposes no UDP socket. Returns -EINVAL for a closed or unknown
    /// descriptor. The query never consumes data.
    static long pendingBytes(ref SocketShardT!L shard, int fd)
    {
        immutable long n = shard.table.rxPending(fd);
        return n < 0 ? -22 : n;
    }

    /// Starts an active open (v5). TCP maps the in-progress handshake to
    /// -EINPROGRESS (-115), like connect(2) on a non-blocking socket. UDP
    /// records the default peer and returns 0. The SYN goes out through
    /// queue; later SYN retransmits, the establishment deadline, and the
    /// handshake answer flow through the normal shard pump. On completion
    /// ready() reports WRITABLE; on failure it reports READABLE | ERROR
    /// and soError() carries the errno.
    static int connect(Q)(ref SocketShardT!L shard, ref Q queue, int fd,
            uint peerIpBe, int port, ulong nowMs, int flushNow) @trusted
    {
        if (port < 0 || port > 65535)
            return -22;
        if (shard.txHoldLen > 0)
        {
            queue.flushAllTx();
            if (!shard.retryHeldTx(queue))
                return -11;
        }
        immutable ubyte[4] ip = beToIpv4(peerIpBe);
        size_t txLen = 0;
        immutable SocketError err = shard.table.connect(fd, ip,
                cast(ushort) port, nowMs, shard.txBuf[], txLen);
        if (txLen > 0)
            shard.stageTxOrHold(queue, txLen);
        if ((flushNow != 0 && queue.txPending() > 0) || queue.txPending() >= 16)
            queue.flushAllTx();
        if (err == SocketError.ok)
            return 0;
        if (err == SocketError.wouldBlock)
            return -115; // -EINPROGRESS: connect_1 armed
        return mapFfmSocketError(err);
    }

    /// Starts a true IPv6 active open (v7 slot 29). The slot itself
    /// carries the family: peerIp6 names the 16-byte wire-order peer
    /// address. TCP only: the ABI exposes no UDP socket, and a UDP
    /// descriptor reports -EINVAL. Semantics match the v4 connect
    /// above: the in-progress handshake maps to -EINPROGRESS (-115),
    /// the SYN goes out through queue, and completion or failure
    /// arrive through ready(), soError(), and the shard pump, under
    /// the same establishment budget.
    static int connect6(Q)(ref SocketShardT!L shard, ref Q queue, int fd,
            const(ubyte)* peerIp6, int port, ulong nowMs, int flushNow) @trusted
    {
        if (port < 0 || port > 65535)
            return -22;
        if (peerIp6 is null)
            return -22;
        if (shard.txHoldLen > 0)
        {
            queue.flushAllTx();
            if (!shard.retryHeldTx(queue))
                return -11;
        }
        ubyte[16] ip6;
        ip6[] = peerIp6[0 .. 16][];
        size_t txLen = 0;
        immutable SocketError err = shard.table.connect6(fd, ip6,
                cast(ushort) port, nowMs, shard.txBuf[], txLen);
        if (txLen > 0)
            shard.stageTxOrHold(queue, txLen);
        if ((flushNow != 0 && queue.txPending() > 0) || queue.txPending() >= 16)
            queue.flushAllTx();
        if (err == SocketError.ok)
            return 0;
        if (err == SocketError.wouldBlock)
            return -115; // -EINPROGRESS: connect_1 armed
        return mapFfmSocketError(err);
    }

    /// Returns the sticky per-fd connect or send error as a positive
    /// errno (v5), 0 when none. Reports ECONNREFUSED for a RST answer,
    /// ETIMEDOUT for an expired handshake, and ECONNRESET for a reset
    /// on an established socket. Returns -EINVAL for a non-socket fd.
    static int soError(ref SocketShardT!L shard, int fd)
    {
        if (!shard.table.isOpen(fd))
            return -22;
        immutable int e = mapFfmSocketError(shard.table.softError(fd));
        return e < 0 ? -e : 0;
    }

    /// Records the SO_REUSEADDR preference (v5 slot 27). A later bind
    /// on this descriptor passes a port whose only holders are
    /// TIME_WAIT records, matching Linux. Returns -EINVAL for a
    /// non-socket fd.
    static int setReuse(ref SocketShardT!L shard, int fd, int on)
    {
        return mapFfmSocketError(shard.table.setReuseAddr(fd, on != 0));
    }

    /// Writes the socket's local endpoint (v5): big-endian numeric IPv4
    /// into *ipBeOut and the host-order port into *portOut. Returns 0 on
    /// success and -EINVAL for a non-socket fd. A socket with no bound
    /// local address yet reports ip 0 and port 0.
    static int localAddr(ref SocketShardT!L shard, int fd, uint* ipBeOut, int* portOut) @trusted
    {
        ubyte[4] ip;
        ushort port = 0;
        if (!shard.table.localOf(fd, ip, port))
            return -22;
        if (ipBeOut !is null)
            *ipBeOut = ipv4ToBe(ip);
        if (portOut !is null)
            *portOut = cast(int) port;
        return 0;
    }

    /// Writes the socket's local endpoint in IPv6 form (v7 slot 30):
    /// the 16-byte wire-order address into ip6Out and the host-order
    /// port into portOut. A v4 socket answers its IPv4-mapped address,
    /// exactly like localOfV6. A dual-stack socket still bound to the
    /// wildcard answers the stack's configured v6 address, the same
    /// rule the segment builder applies to the wire source. A v4
    /// socket still bound to the wildcard answers the stack's
    /// configured v4 address in mapped form, the answer slot 26
    /// reports for the same slot. Returns 0 on success and -EINVAL
    /// for a non-socket fd.
    static int localAddr6(ref SocketShardT!L shard, int fd, ubyte* ip6Out, int* portOut) @trusted
    {
        ubyte[16] ip6;
        ushort port = 0;
        if (!shard.table.localOfV6(fd, ip6, port))
            return -22;
        if (isZeroIp6(ip6))
            ip6 = shard.stack6.config.localIp;
        else if (ip6[10] == 0xFF && ip6[11] == 0xFF)
        {
            // Mapped wildcard: a v4 slot bound to INADDR_ANY. Answer
            // the stack's v4 address in mapped form.
            bool mappedZero = true;
            foreach (i; 0 .. 10)
                if (ip6[i] != 0)
                    mappedZero = false;
            foreach (i; 12 .. 16)
                if (ip6[i] != 0)
                    mappedZero = false;
            if (mappedZero)
                ip6[12 .. 16] = shard.stack.config.localIp[];
        }
        if (ip6Out !is null)
            ip6Out[0 .. 16] = ip6[];
        if (portOut !is null)
            *portOut = cast(int) port;
        return 0;
    }

    /// Drains dirty readiness wake events from shard into outPairs (fd, mask).
    static int drainWakeEvents(ref SocketShardT!L shard, int* outPairs, int maxEvents) @trusted
    {
        if (outPairs is null || maxEvents <= 0 || !shard.table.anyWakeEvents())
            return 0;
        size_t cursor = 0;
        int count = 0;
        while (count < maxEvents)
        {
            immutable int idx = shard.table.nextWakeEvent(cursor);
            if (idx < 0)
                break;
            immutable int fd = shard.fdBase() + idx;
            immutable ubyte cur = shard.table.ready(fd);
            shard.table.clearWakeEvent(idx);
            bool dipTx, dipRx;
            shard.table.takeWakeDip(fd, dipTx, dipRx);
            if (cur != 0)
            {
                outPairs[count * 2] = fd;
                outPairs[count * 2 + 1] = cast(int) cur;
                count++;
            }
        }
        return count;
    }
}
