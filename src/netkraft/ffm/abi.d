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
import netkraft.net.udp.endpoint : UdpPacket;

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
enum uint NK_FFM_VERSION_8 = 8u;
enum uint NK_FFM_VERSION_9 = 9u;
enum uint NK_FFM_VERSION = NK_FFM_VERSION_9;

/// Expected struct sizes in bytes on 64-bit targets.
enum size_t NK_FFM_V1_SIZE = 16 + 16 * (void*).sizeof;
enum size_t NK_FFM_V2_SIZE = 16 + 20 * (void*).sizeof;
enum size_t NK_FFM_V3_SIZE = 16 + 22 * (void*).sizeof;
enum size_t NK_FFM_V4_SIZE = 16 + 24 * (void*).sizeof;
enum size_t NK_FFM_V5_SIZE = 16 + 28 * (void*).sizeof;
enum size_t NK_FFM_V6_SIZE = 16 + 29 * (void*).sizeof;
enum size_t NK_FFM_V7_SIZE = 16 + 36 * (void*).sizeof;
enum size_t NK_FFM_V8_SIZE = 16 + 38 * (void*).sizeof;
enum size_t NK_FFM_V9_SIZE = 16 + 39 * (void*).sizeof;

/// nk_udp_meta.flags bits matching ffm_abi.h.
enum ubyte NK_UDP_META_TRUNC = 1;
enum ubyte NK_UDP_META_PEEK = 2;
enum ubyte NK_UDP_META_BYPASS_PMTU = 4;
enum ubyte NK_UDP_META_NOFLUSH = 8;

/// setsockopt identifiers accepted by set_sockopt (Linux values).
enum int NK_SOL_SOCKET = 1;
enum int NK_SO_REUSEADDR = 2;
enum int NK_SO_REUSEPORT = 15;
enum int NK_IPPROTO_IPV6 = 41;
enum int NK_IPV6_V6ONLY = 26;

enum int NK_IPPROTO_TCP = 6; // set_sockopt level (ticket 2fea09befc)
enum int NK_TCP_FASTOPEN = 23; // Linux TCP_FASTOPEN, int backlog
enum int NK_TCP_FASTOPEN_CONNECT = 30; // Linux TCP_FASTOPEN_CONNECT, int flag

/// Binary-compatible D mirror of `struct nk_udp_meta` in ffm_abi.h (48 bytes).
extern (C) struct FfmUdpMeta
{
    ubyte isIpv6;
    ubyte tos;
    ubyte ttl;
    ubyte flags;
    ushort peerPort;
    ushort localPort;
    ubyte[16] peerIp;
    ubyte[16] localIp;
    uint origLen;
    uint reserved;
}

static assert(FfmUdpMeta.sizeof == 48);
static assert(FfmUdpMeta.peerIp.offsetof == 8);
static assert(FfmUdpMeta.localIp.offsetof == 24);
static assert(FfmUdpMeta.origLen.offsetof == 40);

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
    // v7 UDP slots 29..35.
    extern (C) int function(int) @nogc nothrow socketUdp;
    extern (C) int function(int, const(ubyte)*, int, int) @nogc nothrow bindAddr;
    extern (C) int function(int, const(ubyte)*, int, int) @nogc nothrow connectAddr;
    extern (C) long function(int, const(ubyte)*, size_t, const(FfmUdpMeta)*) @nogc nothrow sendtoMeta;
    extern (C) long function(int, ubyte*, size_t, FfmUdpMeta*) @nogc nothrow recvfromMeta;
    extern (C) int function(int, int, int, const(void)*, size_t) @nogc nothrow setSockopt;
    extern (C) int function(int) @nogc nothrow getMtu;
    /// Dials a true IPv6 peer (v8 slot 36). The family is the slot
    /// itself: ip6 carries the 16-byte wire-order address. The v4
    /// connect slot above stays byte-exact for v1-v7 consumers.
    extern (C) int function(int, const(ubyte)*, int) @nogc nothrow connect6;
    /// Writes the socket's local endpoint in IPv6 form (v8 slot 37):
    /// the 16-byte wire-order address and the host-order port.
    extern (C) int function(int, ubyte*, int*) @nogc nothrow localAddr6;
    /// Active open with TCP Fast Open (v9 slot 38, ticket b11a904f5e).
    extern (C) long function(int, const(ubyte)*, int, int, const(ubyte)*, size_t) @nogc nothrow connectFastOpen;
}

static assert(FfmAbiTable.sizeof == NK_FFM_V9_SIZE,
        "FfmAbiTable size must match struct netkraft_ffm_abi in ffm_abi.h");
static assert(FfmAbiTable.socketUdp.offsetof == 16 + 29 * (void*).sizeof);
static assert(FfmAbiTable.getMtu.offsetof == 16 + 35 * (void*).sizeof);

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
static assert(FfmAbiTable.connect6.offsetof == 16 + 36 * (void*).sizeof);
static assert(FfmAbiTable.localAddr6.offsetof == 16 + 37 * (void*).sizeof);
static assert(FfmAbiTable.connectFastOpen.offsetof == 16 + 38 * (void*).sizeof);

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

    // -----------------------------------------------------------------
    // v7 UDP operations (slots 29..35). [Ticket 8ed5a0d3cc]
    // -----------------------------------------------------------------

    /// Creates a UDP socket. isV6 != 0 makes a dual-stack AF_INET6 socket.
    static int socketUdp(ref SocketShardT!L shard, int isV6)
    {
        immutable int fd = isV6 != 0 ? shard.table.socketV6(
                SocketType.dgram) : shard.table.socket(SocketType.dgram);
        return fd >= 0 ? fd : -24;
    }

    /// Binds a UDP socket. ip points to 16 bytes (IPv4 in bytes 0..3).
    static int bindAddr(ref SocketShardT!L shard, int fd, const(ubyte)* ip, int isV6, int port) @trusted
    {
        if (ip is null || port < 0 || port > 65535)
            return -22;
        if (isV6 != 0)
        {
            ubyte[16] ip6 = ip[0 .. 16];
            return mapFfmSocketError(shard.table.bindV6(fd, ip6, cast(ushort) port));
        }
        ubyte[4] ip4 = ip[0 .. 4];
        return mapFfmSocketError(shard.table.bind(fd, ip4, cast(ushort) port));
    }

    /// Sets or clears the default UDP peer (IPv4 or IPv6).
    /// Zero ip and port 0 clears the peer association (AF_UNSPEC).
    static int connectAddr(ref SocketShardT!L shard, int fd, const(ubyte)* ip,
            int isV6, int port, ulong nowMs) @trusted
    {
        if (ip is null || port < 0 || port > 65535)
            return -22;
        if (port == 0)
        {
            bool allZero = true;
            immutable size_t nbytes = isV6 != 0 ? 16 : 4;
            foreach (i; 0 .. nbytes)
                if (ip[i] != 0)
                    allZero = false;
            if (allZero)
                return mapFfmSocketError(shard.table.disconnectUdp(fd));
        }
        if (isV6 != 0)
        {
            ubyte[16] ip6 = ip[0 .. 16];
            return mapFfmSocketError(shard.table.connectV6(fd, ip6, cast(ushort) port));
        }
        ubyte[4] ip4 = ip[0 .. 4];
        size_t txLen;
        return mapFfmSocketError(shard.table.connect(fd, ip4, cast(ushort) port,
                nowMs, shard.txBuf[], txLen));
    }

    /// Sends one datagram to the peer named in meta. Returns the byte count
    /// or a negative errno. Forwards tos, ttl, BYPASS_PMTU, and NOFLUSH.
    static long sendToMeta(Q)(ref SocketShardT!L shard, ref Q queue, int fd,
            const(ubyte)* data, size_t len, const(FfmUdpMeta)* meta, ulong nowMs, int flushNow) @trusted
    {
        if (meta is null || (data is null && len > 0) || len > cast(size_t) int.max)
            return -22;
        enum ubyte ALLOWED_FLAGS = NK_UDP_META_BYPASS_PMTU | NK_UDP_META_NOFLUSH;
        if ((meta.flags & ~ALLOWED_FLAGS) != 0)
            return -95;
        immutable bool bypassPmtu = (meta.flags & NK_UDP_META_BYPASS_PMTU) != 0;
        immutable int effFlush = (meta.flags & NK_UDP_META_NOFLUSH) != 0 ? 0 : flushNow;
        if (shard.txHoldLen > 0)
        {
            queue.flushAllTx();
            if (!shard.retryHeldTx(queue))
                return -11;
        }
        const(ubyte)[] slice = len > 0 ? data[0 .. len] : null;
        size_t txLen = 0;
        SocketError err;
        if (meta.isIpv6 != 0)
        {
            ubyte[16] dst6 = meta.peerIp;
            err = shard.table.sendToV6(fd, dst6, meta.peerPort, slice, nowMs,
                    shard.txBuf[], txLen, meta.tos, meta.ttl, bypassPmtu);
        }
        else
        {
            ubyte[4] dst4 = meta.peerIp[0 .. 4];
            size_t written;
            err = shard.table.sendTo(fd, dst4, meta.peerPort, slice, nowMs,
                    shard.txBuf[], written, txLen, meta.tos, meta.ttl, bypassPmtu);
        }
        // A cold ARP or NDP miss still leaves the resolution request in txBuf.
        if (txLen > 0)
            shard.stageTxOrHold(queue, txLen);
        if (err == SocketError.ok && shard.txHoldLen == 0)
            shard.drainPendingTx(queue, nowMs, 64);
        if ((effFlush != 0 && queue.txPending() > 0) || queue.txPending() >= 16)
            queue.flushAllTx();
        if (err != SocketError.ok)
            return mapFfmSocketError(err);
        return cast(long) len;
    }

    /// Receives (or peeks with NK_UDP_META_PEEK) one datagram and fills meta.
    /// Returns the bytes copied or a negative errno (-11 on an empty queue).
    static long recvFromMeta(ref SocketShardT!L shard, int fd, ubyte* buf,
            size_t len, FfmUdpMeta* meta) @trusted
    {
        if ((buf is null && len > 0) || len > cast(size_t) long.max)
            return -22;
        immutable bool isPeek = meta !is null && (meta.flags & NK_UDP_META_PEEK) != 0;
        size_t n;
        UdpPacket pkt;
        ushort localPort;
        bool truncated;
        ubyte[] slice = len > 0 ? buf[0 .. len] : null;
        immutable SocketError err = isPeek
            ? shard.table.peekPacket(fd, slice, n, pkt, localPort, truncated)
            : shard.table.recvPacket(fd, slice, n, pkt, localPort, truncated);
        if (err != SocketError.ok)
            return mapFfmSocketError(err);
        if (meta !is null)
        {
            *meta = FfmUdpMeta.init;
            meta.isIpv6 = pkt.isIpv6 ? 1 : 0;
            meta.tos = pkt.tos;
            meta.ttl = pkt.ttl;
            meta.flags = truncated ? NK_UDP_META_TRUNC : 0;
            meta.peerPort = pkt.srcPort;
            meta.localPort = localPort;
            if (pkt.isIpv6)
            {
                meta.peerIp = pkt.srcIp6;
                meta.localIp = pkt.dstIp6;
            }
            else
            {
                meta.peerIp[0 .. 4] = pkt.srcIp[];
                meta.localIp[0 .. 4] = pkt.dstIp[];
            }
            meta.origLen = cast(uint) pkt.length;
        }
        return cast(long) n;
    }

    /// Socket options: SO_REUSEADDR, SO_REUSEPORT, IPV6_V6ONLY, and
    /// TCP/TCP_FASTOPEN. Others report -92.

    static int setSockopt(ref SocketShardT!L shard, int fd, int level, int opt,
            const(void)* val, size_t len) @trusted
    {
        if (!shard.table.isOpen(fd))
            return -22;
        if (level == NK_SOL_SOCKET && opt == NK_SO_REUSEADDR)
        {
            if (val is null || len < int.sizeof)
                return -22;
            return setReuse(shard, fd, *cast(const(int)*) val);
        }
        if (level == NK_SOL_SOCKET && opt == NK_SO_REUSEPORT)
        {
            if (val is null || len < int.sizeof)
                return -22;
            return mapFfmSocketError(shard.table.setReusePort(fd, *cast(const(int)*) val != 0));
        }
        if (level == NK_IPPROTO_IPV6 && opt == NK_IPV6_V6ONLY)
        {
            if (val is null || len < int.sizeof)
                return -22;
            return mapFfmSocketError(shard.table.setIpv6V6Only(fd, *cast(const(int)*) val != 0));
        }
        // TCP Fast Open (ticket 2fea09befc): the v7 set_sockopt slot
        // gains an accepted (level, opt) pair. Linux arms the option
        // with the backlog argument and clears it with 0. No new slot:
        // the v7 table layout stays byte-exact.
        if (level == NK_IPPROTO_TCP && opt == NK_TCP_FASTOPEN)
        {
            if (val is null || len < int.sizeof)
                return -22;
            return mapFfmSocketError(shard.table.setFastOpen(fd, *cast(const(int)*) val));
        }
        if (level == NK_IPPROTO_TCP && opt == NK_TCP_FASTOPEN_CONNECT)
        {
            if (val is null || len < int.sizeof)
                return -22;
            return mapFfmSocketError(shard.table.setFastOpenConnect(fd, *cast(const(int)*) val != 0));
        }
        return -92; // -ENOPROTOOPT

    }

    /// IP MTU of the stack in bytes, or -EINVAL for an unknown fd.
    static int getMtu(ref SocketShardT!L shard, int fd)
    {
        if (!shard.table.isOpen(fd))
            return -22;
        return shard.stack.config.mtu;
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

    /// Starts a true IPv6 active open (v8 slot 36). The slot itself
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

    /// Starts an active TCP Fast Open connection (v9 slot 38, ticket b11a904f5e).
    static long connectFastOpen(Q)(ref SocketShardT!L shard, ref Q queue, int fd,
            const(ubyte)* ipPtr, int isV6, int port, const(ubyte)* dataPtr,
            size_t dataLen, ulong nowMs, int flushNow) @trusted
    {
        if (ipPtr is null || port < 0 || port > 65535)
            return -22;
        if (dataLen > 0 && dataPtr is null)
            return -14; // -EFAULT
        if (shard.txHoldLen > 0)
        {
            queue.flushAllTx();
            if (!shard.retryHeldTx(queue))
                return -11;
        }
        const(ubyte)[] payload = (dataLen > 0 && dataPtr !is null) ? dataPtr[0 .. dataLen] : null;
        size_t written = 0;
        size_t txLen = 0;
        SocketError err;
        if (isV6 != 0)
        {
            ubyte[16] ip6;
            ip6[] = ipPtr[0 .. 16][];
            err = shard.table.connectFastOpen6(fd, ip6, cast(ushort) port,
                    payload, nowMs, shard.txBuf[], written, txLen);
        }
        else
        {
            ubyte[4] ip4;
            ip4[] = ipPtr[0 .. 4][];
            err = shard.table.connectFastOpen(fd, ip4, cast(ushort) port,
                    payload, nowMs, shard.txBuf[], written, txLen);
        }
        if (txLen > 0)
            shard.stageTxOrHold(queue, txLen);
        if ((flushNow != 0 && queue.txPending() > 0) || queue.txPending() >= 16)
            queue.flushAllTx();
        if (err == SocketError.ok)
            return cast(long) written;
        if (err == SocketError.wouldBlock)
            return -115; // -EINPROGRESS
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

    /// Writes the socket's local endpoint in IPv6 form (v8 slot 37):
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
