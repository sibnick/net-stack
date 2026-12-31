/// Dependency-free Linux AF_XDP socket queue for SocketShardT and FfmShardOpsT.
///
/// Mirrors the Linux <linux/if_xdp.h> UAPI directly in -betterC D with zero
/// C library dependencies on the packet hot path. Allocates UMEM and the free
/// frame stack with mmap, maps Fill/Completion/RX/TX rings with acquire and
/// release barriers, and falls back from XDP_ZEROCOPY to XDP_COPY when the
/// driver does not support native zero-copy.
module netkraft.plat.host.af_xdp;

import core.atomic : MemoryOrder, atomicLoad, atomicStore;
import core.stdc.errno : errno, EAGAIN, EBUSY, EINTR, EINVAL, ENOBUFS, ENODEV,
    EOPNOTSUPP, EPROTONOSUPPORT, EWOULDBLOCK;
import core.sys.posix.poll : poll, pollfd, POLLIN;
import core.sys.posix.unistd : close;
import netkraft.plat.host.fd_queue : ClockNsFn, RxDirectSink;
import netkraft.plat.host.time : monotonicNs;
import netkraft.plat.host.tuntap : IFNAMSIZ_MAX;

@safe @nogc nothrow:

// ---------------------------------------------------------------------------
// Linux <linux/if_xdp.h> and <bits/socket.h> UAPI constants
// ---------------------------------------------------------------------------

enum int AF_XDP = 44;
enum int SOL_XDP = 283;
enum int SOCK_RAW = 3;
enum int SOCK_NONBLOCK = 0x800;
enum int SOCK_CLOEXEC = 0x80000;
enum int MSG_DONTWAIT = 0x40;

// Linux Generic Netlink and netdev family constants (<linux/netlink.h>,
// <linux/genetlink.h>, <linux/netdev.h>) for XSK TX checksum capability probe.
private enum int AF_NETLINK = 16;
private enum int NETLINK_GENERIC = 16;
private enum ushort NLM_F_REQUEST = 0x0001;
private enum ushort NLMSG_ERROR = 0x0002;
private enum ushort GENL_ID_CTRL = 16;
private enum ubyte CTRL_CMD_GETFAMILY = 3;
private enum ushort CTRL_ATTR_FAMILY_ID = 1;
private enum ushort CTRL_ATTR_FAMILY_NAME = 2;
private enum ushort NETDEV_CMD_DEV_GET = 1;
private enum ushort NETDEV_A_DEV_IFINDEX = 1;
private enum ushort NETDEV_A_DEV_XSK_FEATURES = 6;
enum ulong NETDEV_XSK_FLAGS_TX_CHECKSUM = 2UL;

enum ushort XDP_SHARED_UMEM = 1 << 0;
enum ushort XDP_COPY = 1 << 1;
enum ushort XDP_ZEROCOPY = 1 << 2;
enum ushort XDP_USE_NEED_WAKEUP = 1 << 3;
enum ushort XDP_USE_SG = 1 << 4;

enum uint XDP_RING_NEED_WAKEUP = 1 << 0;
enum uint XDP_UMEM_TX_METADATA_LEN = 1u << 2;
enum ulong XDP_TXMD_FLAGS_TIMESTAMP = 1UL << 0;
enum ulong XDP_TXMD_FLAGS_CHECKSUM = 1UL << 1;
enum uint XDP_PKT_CONTD = 1u << 0;
enum uint XDP_TX_METADATA = 1u << 1;

enum int XDP_MMAP_OFFSETS = 1;
enum int XDP_RX_RING = 2;
enum int XDP_TX_RING = 3;
enum int XDP_UMEM_REG = 4;
enum int XDP_UMEM_FILL_RING = 5;
enum int XDP_UMEM_COMPLETION_RING = 6;
enum int XDP_STATISTICS = 7;
enum int XDP_OPTIONS = 8;

enum uint XDP_OPTIONS_ZEROCOPY = 1 << 0;

enum long XDP_PGOFF_RX_RING = 0L;
enum long XDP_PGOFF_TX_RING = 0x8000_0000L;
enum long XDP_UMEM_PGOFF_FILL_RING = 0x1_0000_0000L;
enum long XDP_UMEM_PGOFF_COMPLETION_RING = 0x1_8000_0000L;

enum int PROT_READ = 1;
enum int PROT_WRITE = 2;
enum int MAP_SHARED = 0x01;
enum int MAP_PRIVATE = 0x02;
enum int MAP_ANONYMOUS = 0x20;
enum int MAP_POPULATE = 0x08000;

private enum void* MAP_FAILED = cast(void*) -1;

// ---------------------------------------------------------------------------
// Linux <linux/if_xdp.h> UAPI structs
// ---------------------------------------------------------------------------

extern (C) struct SockAddrXdp
{
    ushort sxdp_family;
    ushort sxdp_flags;
    uint sxdp_ifindex;
    uint sxdp_queue_id;
    uint sxdp_shared_umem_fd;
}

extern (C) struct XdpRingOffset
{
    ulong producer;
    ulong consumer;
    ulong desc;
    ulong flags;
}

extern (C) struct XdpMmapOffsets
{
    XdpRingOffset rx;
    XdpRingOffset tx;
    XdpRingOffset fr;
    XdpRingOffset cr;
}

extern (C) struct XdpUmemReg
{
    ulong addr;
    ulong len;
    uint chunk_size;
    uint headroom;
    uint flags;
    uint tx_metadata_len;
}

extern (C) struct XskTxMetadata
{
    ulong flags;
    ushort csum_start;
    ushort csum_offset;
    uint reserved;
}

extern (C) struct XdpDesc
{
    ulong addr;
    uint len;
    uint options;
}

extern (C) struct XdpOptions
{
    uint flags;
}

extern (C) struct XdpStatistics
{
    ulong rx_dropped;
    ulong rx_invalid_descs;
    ulong tx_invalid_descs;
    ulong rx_ring_full;
    ulong rx_fill_ring_empty_descs;
    ulong tx_ring_empty_descs;
}

static assert(SockAddrXdp.sizeof == 16);
static assert(XdpRingOffset.sizeof == 32);
static assert(XdpMmapOffsets.sizeof == 128);
static assert(XdpUmemReg.sizeof == 32);
static assert(XskTxMetadata.sizeof == 16);
static assert(XdpDesc.sizeof == 16);
static assert(XdpOptions.sizeof == 4);
static assert(XdpStatistics.sizeof == 48);

// ---------------------------------------------------------------------------
// C syscall bindings
// ---------------------------------------------------------------------------

private extern (C) @nogc nothrow
{
    int socket(int domain, int type, int protocol);
    int bind(int fd, const(void)* addr, uint len);
    int setsockopt(int fd, int level, int optname, const(void)* optval, uint optlen);
    int getsockopt(int fd, int level, int optname, void* optval, uint* optlen);
    ptrdiff_t sendto(int fd, const(void)* buf, size_t len, int flags,
            const(void)* destAddr, uint addrlen);
    ptrdiff_t recvfrom(int fd, void* buf, size_t len, int flags,
            void* srcAddr, uint* addrlen);
    void* mmap(void* addr, size_t length, int prot, int flags, int fd, long offset);
    int munmap(void* addr, size_t length);
    uint if_nametoindex(const(char)* ifname);
}

private bool isPow2(uint v) pure
{
    return v != 0 && (v & (v - 1)) == 0;
}

private bool isFallbackBindErrno(int err) pure
{
    return err == EOPNOTSUPP || err == EINVAL || err == ENODEV
        || err == EBUSY || err == EPROTONOSUPPORT;
}

private bool isTransientKickErrno(int err) pure
{
    return err == EAGAIN || err == EWOULDBLOCK || err == EBUSY
        || err == ENOBUFS || err == EINTR;
}

// ---------------------------------------------------------------------------
// Generic Netlink netdev XSK feature probe
// ---------------------------------------------------------------------------

private extern (C) struct SockAddrNl
{
    ushort nl_family;
    ushort nl_pad;
    uint nl_pid;
    uint nl_groups;
}

static assert(SockAddrNl.sizeof == 12);

private size_t nlAlign4(size_t n) pure
{
    return (n + 3) & ~cast(size_t) 3;
}

private ushort readU16LE(const(ubyte)[] b, size_t off) pure
{
    return cast(ushort)(cast(ushort) b[off] | (cast(ushort) b[off + 1] << 8));
}

private uint readU32LE(const(ubyte)[] b, size_t off) pure
{
    return cast(uint) b[off]
        | (cast(uint) b[off + 1] << 8)
        | (cast(uint) b[off + 2] << 16)
        | (cast(uint) b[off + 3] << 24);
}

private ulong readU64LE(const(ubyte)[] b, size_t off) pure
{
    return cast(ulong) readU32LE(b, off) | (cast(ulong) readU32LE(b, off + 4) << 32);
}

private void writeU16LE(ubyte[] b, size_t off, ushort v) pure
{
    b[off] = cast(ubyte)(v & 0xFF);
    b[off + 1] = cast(ubyte)((v >> 8) & 0xFF);
}

private void writeU32LE(ubyte[] b, size_t off, uint v) pure
{
    b[off] = cast(ubyte)(v & 0xFF);
    b[off + 1] = cast(ubyte)((v >> 8) & 0xFF);
    b[off + 2] = cast(ubyte)((v >> 16) & 0xFF);
    b[off + 3] = cast(ubyte)((v >> 24) & 0xFF);
}

/// Parses a GENL CTRL_CMD_NEWFAMILY reply and extracts CTRL_ATTR_FAMILY_ID.
bool parseGenlFamilyId(const(ubyte)[] msg, out ushort famId) pure
{
    famId = 0;
    if (msg.length < 20)
        return false;
    immutable uint nlLen = readU32LE(msg, 0);
    immutable ushort nlType = readU16LE(msg, 4);
    if (nlLen < 20 || nlLen > msg.length || nlType == NLMSG_ERROR)
        return false;
    size_t off = 20; // nlmsghdr (16) + genlmsghdr (4)
    while (off + 4 <= nlLen)
    {
        immutable ushort aLen = readU16LE(msg, off);
        immutable ushort aType = cast(ushort)(readU16LE(msg, off + 2) & 0x3FFF);
        if (aLen < 4 || off + aLen > nlLen)
            break;
        if (aType == CTRL_ATTR_FAMILY_ID && aLen >= 6)
        {
            famId = readU16LE(msg, off + 4);
            return famId != 0;
        }
        immutable size_t step = nlAlign4(aLen);
        if (step == 0)
            break;
        off += step;
    }
    return false;
}

/// Parses a NETDEV_CMD_DEV_GET reply and extracts NETDEV_A_DEV_XSK_FEATURES.
bool parseNetdevXskFeaturesReply(const(ubyte)[] msg, out ulong features) pure
{
    features = 0;
    if (msg.length < 20)
        return false;
    immutable uint nlLen = readU32LE(msg, 0);
    immutable ushort nlType = readU16LE(msg, 4);
    if (nlLen < 20 || nlLen > msg.length || nlType == NLMSG_ERROR)
        return false;
    size_t off = 20; // nlmsghdr (16) + genlmsghdr (4)
    while (off + 4 <= nlLen)
    {
        immutable ushort aLen = readU16LE(msg, off);
        immutable ushort aType = cast(ushort)(readU16LE(msg, off + 2) & 0x3FFF);
        if (aLen < 4 || off + aLen > nlLen)
            break;
        if (aType == NETDEV_A_DEV_XSK_FEATURES)
        {
            if (aLen >= 12)
            {
                features = readU64LE(msg, off + 4);
                return true;
            }
            if (aLen >= 8)
            {
                features = cast(ulong) readU32LE(msg, off + 4);
                return true;
            }
            return false;
        }
        immutable size_t step = nlAlign4(aLen);
        if (step == 0)
            break;
        off += step;
    }
    return false;
}

private bool sendAndRecvGenl(int fd, const(ubyte)[] req, ubyte[] resp, out size_t respLen) @trusted
{
    respLen = 0;
    SockAddrNl kernel;
    kernel.nl_family = AF_NETLINK;
    if (sendto(fd, req.ptr, req.length, 0, &kernel, cast(uint) kernel.sizeof)
            != cast(ptrdiff_t) req.length)
        return false;
    pollfd pfd = {fd, POLLIN, 0};
    if (poll(&pfd, 1, 200) <= 0 || (pfd.revents & POLLIN) == 0)
        return false;
    immutable ptrdiff_t n = recvfrom(fd, resp.ptr, resp.length, 0, null, null);
    if (n <= 0)
        return false;
    respLen = cast(size_t) n;
    return true;
}

/// Queries Linux Generic Netlink "netdev" for NETDEV_A_DEV_XSK_FEATURES on ifindex.
/// Returns false on any error or unsupported kernel (fail-safe to software checksum).
bool queryNetdevXskFeatures(uint ifindex, out ulong features) @trusted
{
    features = 0;
    if (ifindex == 0)
        return false;
    immutable int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0)
        return false;
    scope (exit)
        close(fd);

    SockAddrNl local;
    local.nl_family = AF_NETLINK;
    if (bind(fd, &local, cast(uint) local.sizeof) != 0)
        return false;

    // 1. Resolve "netdev" generic netlink family ID.
    static immutable string FAM_NAME = "netdev";
    enum size_t NAME_ATTR_LEN = 4 + FAM_NAME.length + 1;
    enum size_t CTRL_REQ_LEN = 20 + ((NAME_ATTR_LEN + 3) & ~cast(size_t) 3);
    ubyte[CTRL_REQ_LEN] creq;
    writeU32LE(creq[], 0, cast(uint) CTRL_REQ_LEN);
    writeU16LE(creq[], 4, GENL_ID_CTRL);
    writeU16LE(creq[], 6, NLM_F_REQUEST);
    writeU32LE(creq[], 8, 1);
    creq[16] = CTRL_CMD_GETFAMILY;
    creq[17] = 1;
    writeU16LE(creq[], 20, cast(ushort) NAME_ATTR_LEN);
    writeU16LE(creq[], 22, CTRL_ATTR_FAMILY_NAME);
    foreach (i; 0 .. FAM_NAME.length)
        creq[24 + i] = cast(ubyte) FAM_NAME[i];
    creq[24 + FAM_NAME.length] = 0;

    ubyte[4096] resp;
    size_t respLen = 0;
    if (!sendAndRecvGenl(fd, creq[], resp[], respLen))
        return false;
    ushort famId = 0;
    if (!parseGenlFamilyId(resp[0 .. respLen], famId))
        return false;

    // 2. Query NETDEV_CMD_DEV_GET for ifindex.
    ubyte[28] dreq;
    writeU32LE(dreq[], 0, 28);
    writeU16LE(dreq[], 4, famId);
    writeU16LE(dreq[], 6, NLM_F_REQUEST);
    writeU32LE(dreq[], 8, 2);
    dreq[16] = NETDEV_CMD_DEV_GET;
    dreq[17] = 1;
    writeU16LE(dreq[], 20, 8);
    writeU16LE(dreq[], 22, NETDEV_A_DEV_IFINDEX);
    writeU32LE(dreq[], 24, ifindex);

    if (!sendAndRecvGenl(fd, dreq[], resp[], respLen))
        return false;
    return parseNetdevXskFeaturesReply(resp[0 .. respLen], features);
}

// ---------------------------------------------------------------------------
// Configuration and ring wrappers
// ---------------------------------------------------------------------------

/// Sizing and bind parameters for one AF_XDP queue.
struct AfXdpConfig
{
@safe @nogc nothrow pure:
    uint frameSize = 4096;
    uint numFrames = 4096;
    uint rxRingSize = 1024;
    uint txRingSize = 1024;
    uint fillRingSize = 2048;
    uint compRingSize = 1024;
    uint headroom = 0;
    bool forceCopy = false;
    bool useNeedWakeup = true;
    bool enableTxMetadata = false;
    bool enableSg = false;

    /// Returns true when all ring sizes, frame size, and headroom are valid.
    bool isValid() const
    {
        if (frameSize != 2048 && frameSize != 4096)
            return false;
        if (numFrames < 64 || !isPow2(numFrames))
            return false;
        if (rxRingSize < 16 || !isPow2(rxRingSize))
            return false;
        if (txRingSize < 16 || !isPow2(txRingSize))
            return false;
        if (fillRingSize < 16 || !isPow2(fillRingSize))
            return false;
        if (compRingSize < 16 || !isPow2(compRingSize))
            return false;
        if (headroom >= frameSize / 2)
            return false;
        return true;
    }
}

/// Single-producer ring wrapper (Fill ring and TX ring).
/// Callers must invoke producer methods from the single shard-owner thread.
/// cachedProd is non-atomic and is unsafe for concurrent multi-thread access.
struct XdpProdRing(T)
{
@safe @nogc nothrow:
    shared uint* producer;
    shared uint* consumer;
    shared uint* flags;
    T* ring;
    uint size;
    uint mask;
    uint cachedProd;
    uint cachedCons;

    /// Binds the ring to raw mapped pointers and power-of-two size.
    void bind(shared uint* prod, shared uint* cons, shared uint* flg, T* entries, uint ringSize) @trusted
    {
        producer = prod;
        consumer = cons;
        flags = flg;
        ring = entries;
        size = ringSize;
        mask = ringSize - 1;
        cachedProd = prod !is null ? atomicLoad!(MemoryOrder.raw)(*prod) : 0;
        cachedCons = cons !is null ? atomicLoad!(MemoryOrder.raw)(*cons) + ringSize : 0;
    }

    /// Returns the number of free producer slots.
    uint freeCount() @trusted
    {
        uint free = cachedCons - cachedProd;
        if (free > 0)
            return free;
        cachedCons = atomicLoad!(MemoryOrder.acq)(*consumer) + size;
        return cachedCons - cachedProd;
    }

    /// Returns true when the kernel set XDP_RING_NEED_WAKEUP on this ring.
    bool needsWakeup() const @trusted
    {
        if (flags is null)
            return false;
        return (atomicLoad!(MemoryOrder.acq)(*flags) & XDP_RING_NEED_WAKEUP) != 0;
    }

    /// Publishes staged entries to the kernel consumer.
    void publish() @trusted
    {
        atomicStore!(MemoryOrder.rel)(*producer, cachedProd);
    }
}

/// Single-consumer ring wrapper (RX ring and Completion ring).
struct XdpConsRing(T)
{
@safe @nogc nothrow:
    shared uint* producer;
    shared uint* consumer;
    shared uint* flags;
    T* ring;
    uint size;
    uint mask;
    uint cachedProd;
    uint cachedCons;

    /// Binds the ring to raw mapped pointers and power-of-two size.
    void bind(shared uint* prod, shared uint* cons, shared uint* flg, T* entries, uint ringSize) @trusted
    {
        producer = prod;
        consumer = cons;
        flags = flg;
        ring = entries;
        size = ringSize;
        mask = ringSize - 1;
        cachedProd = prod !is null ? atomicLoad!(MemoryOrder.raw)(*prod) : 0;
        cachedCons = cons !is null ? atomicLoad!(MemoryOrder.raw)(*cons) : 0;
    }

    /// Returns up to maxN readable entries currently published by the producer.
    uint peek(uint maxN) @trusted
    {
        uint entries = cachedProd - cachedCons;
        if (entries == 0)
        {
            cachedProd = atomicLoad!(MemoryOrder.acq)(*producer);
            entries = cachedProd - cachedCons;
        }
        return entries < maxN ? entries : maxN;
    }

    /// Releases n consumed entries back to the kernel producer.
    void release(uint n) @trusted
    {
        cachedCons += n;
        atomicStore!(MemoryOrder.rel)(*consumer, cachedCons);
    }
}

// ---------------------------------------------------------------------------
// AfXdpQueue
// ---------------------------------------------------------------------------

/// One AF_XDP socket queue bound to a single (ifname, queueId) pair.
/// Satisfies the duck-typed queue contract of SocketShardT and FfmShardOpsT.
struct AfXdpQueue
{
@safe @nogc nothrow:
    private int fd_ = -1;
    private ushort qid_;
    private uint ifindex_;
    private bool ioErr_;
    private bool zeroCopy_;
    private bool useNeedWakeup_;
    private bool txMetadataActive_;
    private bool txCsumCapable_;
    private bool sgActive_;
    private uint headroom_;
    private bool synthetic_;
    private AfXdpConfig cfg_;

    private ubyte* umem_;
    private size_t umemSize_;
    private void*[4] ringMaps_;
    private size_t[4] ringMapSizes_;

    private XdpProdRing!ulong fillRing_;
    private XdpConsRing!ulong compRing_;
    private XdpConsRing!XdpDesc rxRing_;
    private XdpProdRing!XdpDesc txRing_;

    private ulong* frameStack_;
    private size_t frameStackSize_;
    private uint frameStackTop_;

    private uint rxPendingAvail_;
    private uint txStaged_;
    private uint framesInFill_;
    private uint framesInRx_;
    private uint framesInTxFlight_;

    private ClockNsFn clockNsFn_;

    /// Opens an AF_XDP socket on (ifname, queueId), maps UMEM and all four
    /// rings, and pre-populates the Fill ring. Tries XDP_ZEROCOPY first and
    /// falls back to XDP_COPY when the driver rejects zero-copy.
    bool open(const char[] ifname, ushort queueId, AfXdpConfig cfg = AfXdpConfig.init,
            ClockNsFn clockFn = null) @trusted
    {
        close();
        if (!cfg.isValid() || ifname.length == 0 || ifname.length > IFNAMSIZ_MAX)
            return false;

        char[IFNAMSIZ_MAX + 1] ifz;
        ifz[0 .. ifname.length] = ifname[];
        ifz[ifname.length] = '\0';
        immutable uint idx = if_nametoindex(ifz.ptr);
        if (idx == 0)
            return false;

        cfg_ = cfg;
        qid_ = queueId;
        ifindex_ = idx;
        useNeedWakeup_ = cfg.useNeedWakeup;
        synthetic_ = false;
        clockNsFn_ = clockFn !is null ? clockFn : &monotonicNs;

        // Allocate page-aligned UMEM and free-frame stack via mmap.
        umemSize_ = cast(size_t) cfg.numFrames * cast(size_t) cfg.frameSize;
        void* uPtr = mmap(null, umemSize_, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
        if (uPtr == MAP_FAILED)
        {
            umemSize_ = 0;
            close();
            return false;
        }
        umem_ = cast(ubyte*) uPtr;

        frameStackSize_ = cast(size_t) cfg.numFrames * ulong.sizeof;
        void* fsPtr = mmap(null, frameStackSize_, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (fsPtr == MAP_FAILED)
        {
            frameStackSize_ = 0;
            close();
            return false;
        }
        frameStack_ = cast(ulong*) fsPtr;

        fd_ = socket(AF_XDP, SOCK_RAW | SOCK_CLOEXEC, 0);
        if (fd_ < 0)
        {
            close();
            return false;
        }

        XdpUmemReg mr;
        mr.addr = cast(ulong) umem_;
        mr.len = cast(ulong) umemSize_;
        mr.chunk_size = cfg.frameSize;
        txMetadataActive_ = false;
        headroom_ = cfg.headroom;
        if (cfg.enableTxMetadata)
        {
            immutable uint mdHead = cfg.headroom >= XskTxMetadata.sizeof
                ? cfg.headroom : cast(uint) XskTxMetadata.sizeof;
            mr.headroom = mdHead;
            mr.flags = XDP_UMEM_TX_METADATA_LEN;
            mr.tx_metadata_len = cast(uint) XskTxMetadata.sizeof;
            if (setsockopt(fd_, SOL_XDP, XDP_UMEM_REG, &mr, cast(uint) mr.sizeof) == 0)
            {
                txMetadataActive_ = true;
                headroom_ = mdHead;
            }
            else if (isFallbackBindErrno(errno))
            {
                mr.headroom = cfg.headroom;
                mr.flags = 0;
                mr.tx_metadata_len = 0;
                if (setsockopt(fd_, SOL_XDP, XDP_UMEM_REG, &mr, cast(uint) mr.sizeof) != 0)
                {
                    close();
                    return false;
                }
            }
            else
            {
                close();
                return false;
            }
        }
        else
        {
            mr.headroom = cfg.headroom;
            mr.flags = 0;
            mr.tx_metadata_len = 0;
            if (setsockopt(fd_, SOL_XDP, XDP_UMEM_REG, &mr, cast(uint) mr.sizeof) != 0)
            {
                close();
                return false;
            }
        }

        if (setsockopt(fd_, SOL_XDP, XDP_UMEM_FILL_RING, &cfg.fillRingSize, uint.sizeof) != 0
                || setsockopt(fd_, SOL_XDP, XDP_UMEM_COMPLETION_RING, &cfg.compRingSize, uint.sizeof) != 0
                || setsockopt(fd_, SOL_XDP, XDP_RX_RING, &cfg.rxRingSize, uint.sizeof) != 0
                || setsockopt(fd_, SOL_XDP, XDP_TX_RING, &cfg.txRingSize, uint.sizeof) != 0)
        {
            close();
            return false;
        }

        XdpMmapOffsets off;
        uint offLen = cast(uint) off.sizeof;
        if (getsockopt(fd_, SOL_XDP, XDP_MMAP_OFFSETS, &off, &offLen) != 0)
        {
            close();
            return false;
        }

        if (!mapRing!(ulong, true)(0, off.fr, cfg.fillRingSize, XDP_UMEM_PGOFF_FILL_RING, fillRing_)
                || !mapRing!(ulong, false)(1, off.cr, cfg.compRingSize, XDP_UMEM_PGOFF_COMPLETION_RING, compRing_)
                || !mapRing!(XdpDesc, false)(2, off.rx, cfg.rxRingSize, XDP_PGOFF_RX_RING, rxRing_)
                || !mapRing!(XdpDesc, true)(3, off.tx, cfg.txRingSize, XDP_PGOFF_TX_RING, txRing_))
        {
            close();
            return false;
        }

        immutable ushort wakeFlag = cfg.useNeedWakeup ? XDP_USE_NEED_WAKEUP : 0;
        immutable ushort sgFlag = cfg.enableSg ? XDP_USE_SG : 0;
        SockAddrXdp sa;
        sa.sxdp_family = cast(ushort) AF_XDP;
        sa.sxdp_ifindex = idx;
        sa.sxdp_queue_id = queueId;
        sa.sxdp_shared_umem_fd = 0;

        bool bound = false;
        sgActive_ = false;
        if (!cfg.forceCopy)
        {
            sa.sxdp_flags = cast(ushort)(XDP_ZEROCOPY | wakeFlag | sgFlag);
            if (bind(fd_, &sa, cast(uint) sa.sizeof) == 0)
            {
                bound = true;
                sgActive_ = cfg.enableSg;
            }
            else if (!isFallbackBindErrno(errno))
            {
                close();
                return false;
            }
        }
        if (!bound && cfg.enableSg)
        {
            sa.sxdp_flags = cast(ushort)(XDP_COPY | wakeFlag | XDP_USE_SG);
            if (bind(fd_, &sa, cast(uint) sa.sizeof) == 0)
            {
                bound = true;
                sgActive_ = true;
            }
            else if (!isFallbackBindErrno(errno))
            {
                close();
                return false;
            }
        }
        if (!bound)
        {
            sa.sxdp_flags = cast(ushort)(XDP_COPY | wakeFlag);
            if (bind(fd_, &sa, cast(uint) sa.sizeof) != 0)
            {
                close();
                return false;
            }
        }

        XdpOptions xopts;
        uint xoptsLen = cast(uint) xopts.sizeof;
        if (getsockopt(fd_, SOL_XDP, XDP_OPTIONS, &xopts, &xoptsLen) == 0)
            zeroCopy_ = (xopts.flags & XDP_OPTIONS_ZEROCOPY) != 0;
        else
            zeroCopy_ = false;

        // Verify TX checksum offload capability: in COPY mode the kernel
        // executes XDP_TXMD_FLAGS_CHECKSUM in software xsk_generic_xmit.
        // In ZEROCOPY mode the NIC driver must advertise
        // NETDEV_XSK_FLAGS_TX_CHECKSUM via generic netlink "netdev".
        txCsumCapable_ = false;
        if (txMetadataActive_)
        {
            if (zeroCopy_)
            {
                ulong xskFeats = 0;
                txCsumCapable_ = queryNetdevXskFeatures(idx, xskFeats)
                    && (xskFeats & NETDEV_XSK_FLAGS_TX_CHECKSUM) != 0;
            }
            else
            {
                txCsumCapable_ = true;
            }
        }

        resetFramePool();
        refillFillRing();
        return true;
    }

    /// Binds this queue to caller-owned in-memory UMEM and rings for unit tests.
    bool initSynthetic(ushort queueId, AfXdpConfig cfg, ubyte* umemPtr, ulong* frameStackPtr,
            ref XdpProdRing!ulong fill, ref XdpConsRing!ulong comp,
            ref XdpConsRing!XdpDesc rx, ref XdpProdRing!XdpDesc tx,
            ClockNsFn clockFn = null) @trusted
    {
        close();
        if (!cfg.isValid() || umemPtr is null || frameStackPtr is null)
            return false;
        cfg_ = cfg;
        qid_ = queueId;
        synthetic_ = true;
        useNeedWakeup_ = cfg.useNeedWakeup;
        txMetadataActive_ = cfg.enableTxMetadata;
        txCsumCapable_ = cfg.enableTxMetadata;
        sgActive_ = cfg.enableSg;
        headroom_ = (cfg.enableTxMetadata && cfg.headroom < XskTxMetadata.sizeof)
            ? cast(uint) XskTxMetadata.sizeof : cfg.headroom;
        clockNsFn_ = clockFn !is null ? clockFn : &monotonicNs;
        umem_ = umemPtr;
        umemSize_ = cast(size_t) cfg.numFrames * cast(size_t) cfg.frameSize;
        frameStack_ = frameStackPtr;
        frameStackSize_ = cast(size_t) cfg.numFrames * ulong.sizeof;
        fillRing_ = fill;
        compRing_ = comp;
        rxRing_ = rx;
        txRing_ = tx;
        resetFramePool();
        refillFillRing();
        return true;
    }

    /// Unmaps rings, UMEM, and frame stack, and closes the XSK descriptor.
    /// Safe to call more than once.
    void close() @trusted
    {
        if (!synthetic_)
        {
            foreach (i; 0 .. ringMaps_.length)
            {
                if (ringMaps_[i] !is null && ringMapSizes_[i] > 0)
                    munmap(ringMaps_[i], ringMapSizes_[i]);
                ringMaps_[i] = null;
                ringMapSizes_[i] = 0;
            }
            if (umem_ !is null && umemSize_ > 0)
                munmap(umem_, umemSize_);
            if (frameStack_ !is null && frameStackSize_ > 0)
                munmap(frameStack_, frameStackSize_);
            if (fd_ >= 0)
                .close(fd_);
        }
        fd_ = -1;
        umem_ = null;
        umemSize_ = 0;
        frameStack_ = null;
        frameStackSize_ = 0;
        frameStackTop_ = 0;
        ifindex_ = 0;
        ioErr_ = false;
        zeroCopy_ = false;
        txMetadataActive_ = false;
        txCsumCapable_ = false;
        sgActive_ = false;
        headroom_ = 0;
        synthetic_ = false;
        rxPendingAvail_ = 0;
        txStaged_ = 0;
        framesInFill_ = 0;
        framesInRx_ = 0;
        framesInTxFlight_ = 0;
        fillRing_ = XdpProdRing!ulong.init;
        compRing_ = XdpConsRing!ulong.init;
        rxRing_ = XdpConsRing!XdpDesc.init;
        txRing_ = XdpProdRing!XdpDesc.init;
    }

    /// Returns the queue identifier bound to this socket.
    ushort queueId() const pure
    {
        return qid_;
    }

    /// Returns the AF_XDP socket descriptor, or -1 when closed or synthetic.
    int xskFd() const pure
    {
        return fd_;
    }

    /// Returns true when the driver accepted XDP_ZEROCOPY bind mode.
    bool isZeroCopy() const pure
    {
        return zeroCopy_;
    }

    /// Returns true after a hard socket error latched.
    bool hasIoError() const pure
    {
        return ioErr_;
    }

    /// Returns true when XDP_UMEM_TX_METADATA_LEN offload hints are active.
    bool txMetadataActive() const pure
    {
        return txMetadataActive_;
    }

    /// Returns true when scatter-gather multi-chunk frames (XDP_USE_SG) are active.
    bool sgActive() const pure
    {
        return sgActive_;
    }

    /// Returns true when hardware TX checksum metadata offload is active
    /// and supported by the active datapath (verified via netdev genl in
    /// zero-copy mode, or kernel generic transmit in copy mode).
    bool supportsChecksumOffload() const pure
    {
        return txMetadataActive_ && txCsumCapable_;
    }

    /// Reads kernel AF_XDP drop and invalid-descriptor counters via XDP_STATISTICS.
    /// Returns false when the queue is closed, synthetic, or getsockopt fails.
    bool readStatistics(out XdpStatistics stats) const @trusted
    {
        stats = XdpStatistics.init;
        if (synthetic_ || fd_ < 0)
            return false;
        uint optLen = cast(uint) stats.sizeof;
        return getsockopt(fd_, SOL_XDP, XDP_STATISTICS, &stats, &optLen) == 0
            && optLen >= XdpStatistics.sizeof;
    }

    /// P0 AF_XDP uses single-MSS frames; GSO offload is Stage P1.
    bool supportsSegmentOffload() const pure
    {
        return false;
    }

    /// Returns staged TX frames not yet published by flushAllTx().
    size_t txPending() const pure
    {
        return txStaged_;
    }

    /// Returns RX frames peeked by pollRx() and not yet popped.
    size_t rxPending() const pure
    {
        return rxPendingAvail_;
    }

    /// Returns true when at least one RX descriptor is ready in userspace.
    bool hasRxPending() @trusted
    {
        return rxPendingAvail_ > 0 || (rxRing_.ring !is null && rxRing_.peek(1) > 0);
    }

    /// Returns frames currently waiting in the Fill ring.
    uint fillCount() const pure
    {
        return framesInFill_;
    }

    /// Returns TX frames published and awaiting Completion recycling.
    uint txInFlight() const pure
    {
        return framesInTxFlight_;
    }

    /// Returns available chunks on the free-frame stack.
    uint freeFrameCount() const pure
    {
        return frameStackTop_;
    }

    /// Returns total UMEM chunk count configured on this queue.
    uint totalFrameCount() const pure
    {
        return cfg_.numFrames;
    }

    /// Returns the sum of all tracked frames (must equal totalFrameCount()).
    uint accountedFrameCount() const pure
    {
        return frameStackTop_ + framesInFill_ + framesInRx_ + txStaged_ + framesInTxFlight_;
    }

    /// Reclaims completed TX frame addresses from the Completion ring.
    uint reclaimCompletions() @trusted
    {
        if (frameStack_ is null || compRing_.ring is null)
            return 0;
        uint reclaimed = 0;
        while (true)
        {
            immutable uint n = compRing_.peek(64);
            if (n == 0)
                break;
            foreach (i; 0 .. n)
            {
                immutable ulong rawAddr = compRing_.ring[(compRing_.cachedCons + i) & compRing_.mask];
                returnChunk(rawAddr);
                if (framesInTxFlight_ > 0)
                    framesInTxFlight_ -= 1;
                reclaimed += 1;
            }
            compRing_.release(n);
        }
        return reclaimed;
    }

    /// Populates the Fill ring up to half the UMEM pool (leaving room for TX).
    uint refillFillRing() @trusted
    {
        if (frameStack_ is null || fillRing_.ring is null)
            return 0;
        immutable uint half = cfg_.numFrames / 2;
        immutable uint fillTarget = cfg_.fillRingSize < half ? cfg_.fillRingSize : half;
        uint added = 0;
        while (framesInFill_ < fillTarget && frameStackTop_ > 0)
        {
            immutable uint free = fillRing_.freeCount();
            if (free == 0)
                break;
            uint batch = fillTarget - framesInFill_;
            if (batch > frameStackTop_)
                batch = frameStackTop_;
            if (batch > free)
                batch = free;
            foreach (i; 0 .. batch)
            {
                frameStackTop_ -= 1;
                fillRing_.ring[(fillRing_.cachedProd + i) & fillRing_.mask] = frameStack_[frameStackTop_];
            }
            fillRing_.cachedProd += batch;
            framesInFill_ += batch;
            added += batch;
        }
        if (added > 0)
            fillRing_.publish();
        if (!synthetic_ && fd_ >= 0 && useNeedWakeup_ && fillRing_.needsWakeup())
            kickRx();
        return added;
    }

    /// Reclaims completions, refills Fill, and peeks up to maxBurst RX frames.
    size_t pollRx(size_t maxBurst = 32) @trusted
    {
        if (ioErr_ || rxRing_.ring is null)
            return 0;
        reclaimCompletions();
        refillFillRing();
        if (rxPendingAvail_ > 0)
            return rxPendingAvail_;
        immutable uint want = maxBurst > uint.max ? uint.max : cast(uint) maxBurst;
        immutable uint avail = rxRing_.peek(want);
        if (avail == 0)
            return 0;
        rxPendingAvail_ = avail;
        if (framesInFill_ >= avail)
            framesInFill_ -= avail;
        else
            framesInFill_ = 0;
        framesInRx_ += avail;
        return avail;
    }

    /// Pops one RX frame (reassembling XDP_PKT_CONTD chunks) into dst and
    /// returns all UMEM chunks to the free stack.
    bool recvPacketChecked(ubyte[] dst, out size_t len, out ulong tsNs, out bool hwCsumValid) @trusted
    {
        len = 0;
        tsNs = 0;
        hwCsumValid = false;
        if (rxPendingAvail_ == 0 || rxRing_.ring is null || umem_ is null)
            return false;

        size_t total = 0;
        bool valid = true;
        while (rxPendingAvail_ > 0)
        {
            immutable XdpDesc d = rxRing_.ring[rxRing_.cachedCons & rxRing_.mask];
            rxRing_.release(1);
            rxPendingAvail_ -= 1;
            if (framesInRx_ > 0)
                framesInRx_ -= 1;

            if (valid && d.addr < umemSize_ && d.len > 0 && d.len <= umemSize_ - d.addr
                    && total + d.len <= dst.length)
            {
                const(ubyte)[] src = umem_[cast(size_t) d.addr .. cast(size_t)(d.addr + d.len)];
                dst[total .. total + d.len] = src[];
                total += d.len;
            }
            else
            {
                valid = false;
            }
            returnChunk(d.addr);
            if ((d.options & XDP_PKT_CONTD) == 0)
                break;
        }

        if (rxPendingAvail_ == 0)
            refillFillRing();
        if (valid && total > 0)
        {
            len = total;
            tsNs = clockNsFn_ !is null ? clockNsFn_() : 0;
            hwCsumValid = false;
            return true;
        }
        return false;
    }

    /// Invokes sink zero-copy directly on UMEM slices for up to maxBurst frames.
    /// Reassembles XDP_PKT_CONTD multi-chunk frames into a local jumbo buffer.
    /// Stops early when sink returns false.
    size_t pollRxDirect(RxDirectSink sink, void* ctx, size_t maxBurst = 32) @trusted
    {
        if (ioErr_ || sink is null || rxRing_.ring is null || umem_ is null)
            return 0;
        reclaimCompletions();
        refillFillRing();
        immutable uint want = maxBurst > uint.max ? uint.max : cast(uint) maxBurst;
        immutable uint avail = rxRing_.peek(want);
        if (avail == 0)
            return 0;

        ubyte[9216] jumboBuf;
        uint consumed = 0;
        while (consumed < avail)
        {
            immutable XdpDesc first = rxRing_.ring[(rxRing_.cachedCons + consumed) & rxRing_.mask];
            consumed += 1;
            bool keepGoing = true;
            immutable ulong tsNs = clockNsFn_ !is null ? clockNsFn_() : 0;

            if ((first.options & XDP_PKT_CONTD) == 0)
            {
                if (first.addr < umemSize_ && first.len > 0 && first.len <= umemSize_ - first.addr)
                {
                    const(ubyte)[] frame = umem_[cast(size_t) first.addr .. cast(size_t)(first.addr + first.len)];
                    keepGoing = sink(ctx, frame, tsNs, false);
                }
                returnChunk(first.addr);
            }
            else
            {
                size_t total = 0;
                bool valid = true;
                if (first.addr < umemSize_ && first.len > 0 && first.len <= umemSize_ - first.addr
                        && first.len <= jumboBuf.length)
                {
                    jumboBuf[0 .. first.len] = umem_[cast(size_t) first.addr .. cast(size_t)(first.addr + first.len)];
                    total = first.len;
                }
                else
                {
                    valid = false;
                }
                returnChunk(first.addr);

                while (true)
                {
                    if (consumed >= avail)
                    {
                        immutable uint more = rxRing_.peek(consumed + 1);
                        if (more <= consumed)
                        {
                            valid = false;
                            break;
                        }
                    }
                    immutable XdpDesc cont = rxRing_.ring[(rxRing_.cachedCons + consumed) & rxRing_.mask];
                    consumed += 1;
                    if (valid && cont.addr < umemSize_ && cont.len > 0
                            && cont.len <= umemSize_ - cont.addr
                            && total + cont.len <= jumboBuf.length)
                    {
                        jumboBuf[total .. total + cont.len] =
                            umem_[cast(size_t) cont.addr .. cast(size_t)(cont.addr + cont.len)];
                        total += cont.len;
                    }
                    else
                    {
                        valid = false;
                    }
                    returnChunk(cont.addr);
                    if ((cont.options & XDP_PKT_CONTD) == 0)
                        break;
                }
                if (valid && total > 0)
                    keepGoing = sink(ctx, jumboBuf[0 .. total], tsNs, false);
            }

            if (!keepGoing)
                break;
        }
        rxRing_.release(consumed);
        if (framesInFill_ >= consumed)
            framesInFill_ -= consumed;
        else
            framesInFill_ = 0;
        refillFillRing();
        return consumed;
    }

    /// Copies frame into free UMEM chunk(s), writes XskTxMetadata when active
    /// and csumSeed is set, and queues TX descriptor(s). Supports multi-chunk
    /// scatter-gather frames via XDP_PKT_CONTD when sgActive() is true.
    /// Thread affinity: callers must run on the single shard-owner thread.
    /// txRing_.cachedProd, txStaged_, and frameStackTop_ are non-atomic.
    bool stageTxMarked(const(ubyte)[] frame, const bool csumSeed,
            const ushort csumStart, const ushort csumOffset) @trusted
    {
        if (ioErr_ || txRing_.ring is null || umem_ is null || frameStack_ is null)
            return false;
        if (frame.length == 0 || headroom_ >= cfg_.frameSize)
            return false;
        immutable size_t maxPayload = cast(size_t)(cfg_.frameSize - headroom_);

        if (frame.length <= maxPayload)
        {
            if (txRing_.freeCount() == 0 || frameStackTop_ == 0)
                reclaimCompletions();
            if (txRing_.freeCount() == 0 || frameStackTop_ == 0)
                return false;

            frameStackTop_ -= 1;
            immutable ulong chunkBase = frameStack_[frameStackTop_];
            immutable ulong pktAddr = chunkBase + headroom_;
            umem_[cast(size_t) pktAddr .. cast(size_t) pktAddr + frame.length] = frame[];

            uint opts = 0;
            if (txMetadataActive_ && txCsumCapable_ && csumSeed && csumStart > 0
                    && headroom_ >= XskTxMetadata.sizeof)
            {
                auto md = cast(XskTxMetadata*)(umem_ + cast(size_t)(pktAddr - XskTxMetadata.sizeof));
                md.flags = XDP_TXMD_FLAGS_CHECKSUM;
                md.csum_start = csumStart;
                md.csum_offset = csumOffset;
                md.reserved = 0;
                opts |= XDP_TX_METADATA;
            }

            immutable uint slot = txRing_.cachedProd & txRing_.mask;
            txRing_.ring[slot] = XdpDesc(pktAddr, cast(uint) frame.length, opts);
            txRing_.cachedProd += 1;
            txStaged_ += 1;
            return true;
        }

        if (!sgActive_)
            return false;

        immutable size_t numChunks = (frame.length + maxPayload - 1) / maxPayload;
        if (numChunks > txRing_.size)
            return false;
        if (txRing_.freeCount() < numChunks || frameStackTop_ < numChunks)
            reclaimCompletions();
        if (txRing_.freeCount() < numChunks || frameStackTop_ < numChunks)
            return false;

        size_t off = 0;
        foreach (i; 0 .. numChunks)
        {
            immutable size_t take = (frame.length - off) < maxPayload
                ? (frame.length - off) : maxPayload;
            frameStackTop_ -= 1;
            immutable ulong chunkBase = frameStack_[frameStackTop_];
            immutable ulong pktAddr = chunkBase + headroom_;
            umem_[cast(size_t) pktAddr .. cast(size_t) pktAddr + take] = frame[off .. off + take];

            uint opts = (i + 1 < numChunks) ? XDP_PKT_CONTD : 0;
            if (i == 0 && txMetadataActive_ && txCsumCapable_ && csumSeed && csumStart > 0
                    && headroom_ >= XskTxMetadata.sizeof)
            {
                auto md = cast(XskTxMetadata*)(umem_ + cast(size_t)(pktAddr - XskTxMetadata.sizeof));
                md.flags = XDP_TXMD_FLAGS_CHECKSUM;
                md.csum_start = csumStart;
                md.csum_offset = csumOffset;
                md.reserved = 0;
                opts |= XDP_TX_METADATA;
            }

            immutable uint slot = txRing_.cachedProd & txRing_.mask;
            txRing_.ring[slot] = XdpDesc(pktAddr, cast(uint) take, opts);
            txRing_.cachedProd += 1;
            txStaged_ += 1;
            off += take;
        }
        return true;
    }

    /// Copies frame into a free UMEM chunk and queues a TX descriptor.
    /// Returns false when the TX ring or free-frame stack is exhausted.
    /// Thread affinity: callers must run on the single shard-owner thread.
    bool stageTxBatched(const(ubyte)[] frame, const bool csumSeed = false) @trusted
    {
        return stageTxMarked(frame, csumSeed, 0, 0);
    }

    /// Publishes staged TX descriptors, kicks the kernel when required, and
    /// reclaims completed frames.
    /// Thread affinity: callers must run on the single shard-owner thread.
    size_t flushAllTx() @trusted
    {
        if (txRing_.ring is null)
            return 0;
        reclaimCompletions();

        if (txStaged_ == 0)
        {
            if (!synthetic_ && fd_ >= 0 && framesInTxFlight_ > 0
                    && (!useNeedWakeup_ || txRing_.needsWakeup()))
            {
                kickTx();
                reclaimCompletions();
            }
            return 0;
        }

        txRing_.publish();
        immutable uint flushed = txStaged_;
        framesInTxFlight_ += flushed;
        txStaged_ = 0;

        if (!synthetic_ && fd_ >= 0 && (!useNeedWakeup_ || txRing_.needsWakeup()))
            kickTx();
        reclaimCompletions();
        return flushed;
    }

private:

    bool mapRing(T, bool isProd)(size_t mapIdx, const ref XdpRingOffset off,
            uint ringSize, long pgoff, out XdpProdRing!T prodOut) @trusted
            if (isProd)
    {
        immutable size_t mapSize = cast(size_t) off.desc + cast(size_t) ringSize * T.sizeof;
        void* ptr = mmap(null, mapSize, PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_POPULATE, fd_, pgoff);
        if (ptr == MAP_FAILED)
            return false;
        ringMaps_[mapIdx] = ptr;
        ringMapSizes_[mapIdx] = mapSize;
        auto base = cast(ubyte*) ptr;
        prodOut.bind(cast(shared uint*)(base + off.producer),
                cast(shared uint*)(base + off.consumer),
                cast(shared uint*)(base + off.flags),
                cast(T*)(base + off.desc), ringSize);
        return true;
    }

    bool mapRing(T, bool isProd)(size_t mapIdx, const ref XdpRingOffset off,
            uint ringSize, long pgoff, out XdpConsRing!T consOut) @trusted
            if (!isProd)
    {
        immutable size_t mapSize = cast(size_t) off.desc + cast(size_t) ringSize * T.sizeof;
        void* ptr = mmap(null, mapSize, PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_POPULATE, fd_, pgoff);
        if (ptr == MAP_FAILED)
            return false;
        ringMaps_[mapIdx] = ptr;
        ringMapSizes_[mapIdx] = mapSize;
        auto base = cast(ubyte*) ptr;
        consOut.bind(cast(shared uint*)(base + off.producer),
                cast(shared uint*)(base + off.consumer),
                cast(shared uint*)(base + off.flags),
                cast(T*)(base + off.desc), ringSize);
        return true;
    }

    void resetFramePool() @trusted
    {
        frameStackTop_ = 0;
        for (uint i = cfg_.numFrames; i > 0; i--)
        {
            frameStack_[frameStackTop_] = cast(ulong)(i - 1) * cast(ulong) cfg_.frameSize;
            frameStackTop_ += 1;
        }
        framesInFill_ = 0;
        framesInRx_ = 0;
        rxPendingAvail_ = 0;
        txStaged_ = 0;
        framesInTxFlight_ = 0;
    }

    void returnChunk(ulong rawAddr) @trusted
    {
        if (rawAddr >= umemSize_ || frameStackTop_ >= cfg_.numFrames)
            return;
        immutable ulong chunkMask = ~cast(ulong)(cfg_.frameSize - 1);
        frameStack_[frameStackTop_] = rawAddr & chunkMask;
        frameStackTop_ += 1;
    }

    void kickTx() @trusted
    {
        immutable ptrdiff_t rc = sendto(fd_, null, 0, MSG_DONTWAIT, null, 0);
        if (rc < 0 && !isTransientKickErrno(errno))
            ioErr_ = true;
    }

    void kickRx() @trusted
    {
        immutable ptrdiff_t rc = recvfrom(fd_, null, 0, MSG_DONTWAIT, null, null);
        if (rc < 0 && !isTransientKickErrno(errno))
            ioErr_ = true;
    }
}

version (unittest)
{
    import core.stdc.stdlib : free, malloc;
    import core.stdc.string : memset;
    import netkraft.ffm.abi : FfmShardOpsT, ipv4ToBe;
    import netkraft.meta.config : TestLimits;
    import netkraft.net.ipv4.dispatch : Ipv4Config;
    import netkraft.net.wire.checksum : internetChecksum, tcpChecksum;
    import netkraft.net.wire.endian : writeU16BE;
    import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPPROTO_TCP,
        IPV4_HLEN_MIN, Ipv4Header, TCP_ACK, TCP_HLEN_MIN, TCP_PSH, TCP_SYN,
        TcpHeader, parseTcpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader;
    import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;
    import netkraft.posix.shard : SocketShardT;

    private struct SynthRings
    {
    @nogc nothrow:
        enum uint FRAMES = 64;
        enum uint FRAME_SZ = 2048;
        enum uint RING_SZ = 32;

        ubyte[FRAMES * FRAME_SZ] umem;
        ulong[FRAMES] frameStack;

        shared uint frProd, frCons, frFlags;
        ulong[RING_SZ] frDesc;
        shared uint crProd, crCons, crFlags;
        ulong[RING_SZ] crDesc;
        shared uint rxProd, rxCons, rxFlags;
        XdpDesc[RING_SZ] rxDesc;
        shared uint txProd, txCons, txFlags;
        XdpDesc[RING_SZ] txDesc;

        void attach(ref AfXdpQueue q, uint headroom = 0,
                bool enableTxMetadata = false, bool enableSg = false) @trusted
        {
            frProd = 0; frCons = 0; frFlags = 0;
            crProd = 0; crCons = 0; crFlags = 0;
            rxProd = 0; rxCons = 0; rxFlags = 0;
            txProd = 0; txCons = 0; txFlags = 0;

            AfXdpConfig cfg;
            cfg.frameSize = FRAME_SZ;
            cfg.numFrames = FRAMES;
            cfg.rxRingSize = RING_SZ;
            cfg.txRingSize = RING_SZ;
            cfg.fillRingSize = RING_SZ;
            cfg.compRingSize = RING_SZ;
            cfg.headroom = headroom;
            cfg.enableTxMetadata = enableTxMetadata;
            cfg.enableSg = enableSg;

            XdpProdRing!ulong fill;
            fill.bind(&frProd, &frCons, &frFlags, frDesc.ptr, RING_SZ);
            XdpConsRing!ulong comp;
            comp.bind(&crProd, &crCons, &crFlags, crDesc.ptr, RING_SZ);
            XdpConsRing!XdpDesc rx;
            rx.bind(&rxProd, &rxCons, &rxFlags, rxDesc.ptr, RING_SZ);
            XdpProdRing!XdpDesc tx;
            tx.bind(&txProd, &txCons, &txFlags, txDesc.ptr, RING_SZ);

            assert(q.initSynthetic(0, cfg, umem.ptr, frameStack.ptr, fill, comp, rx, tx,
                    &synthClockNs));
        }

        /// Moves one frame from Fill into RX (simulating kernel NIC RX).
        void injectRx(const(ubyte)[] pkt) @trusted
        {
            immutable uint fc = atomicLoad!(MemoryOrder.raw)(frCons);
            immutable uint fp = atomicLoad!(MemoryOrder.raw)(frProd);
            assert(fp > fc);
            immutable ulong addr = frDesc[fc & (RING_SZ - 1)];
            atomicStore!(MemoryOrder.raw)(frCons, fc + 1);
            umem[cast(size_t) addr .. cast(size_t) addr + pkt.length] = pkt[];
            immutable uint rp = atomicLoad!(MemoryOrder.raw)(rxProd);
            rxDesc[rp & (RING_SZ - 1)] = XdpDesc(addr, cast(uint) pkt.length, 0);
            atomicStore!(MemoryOrder.rel)(rxProd, rp + 1);
        }

        /// Drains all published TX descriptors into dst and completes them.
        size_t drainTxAndComplete(ubyte[][] outFrames, size_t[] outLens) @trusted
        {
            immutable uint tp = atomicLoad!(MemoryOrder.acq)(txProd);
            uint tc = atomicLoad!(MemoryOrder.raw)(txCons);
            size_t count = 0;
            while (tc < tp)
            {
                immutable XdpDesc d = txDesc[tc & (RING_SZ - 1)];
                if (count < outFrames.length && d.len <= outFrames[count].length)
                {
                    outFrames[count][0 .. d.len] = umem[cast(size_t) d.addr .. cast(size_t)(d.addr + d.len)];
                    outLens[count] = d.len;
                }
                immutable uint cp = atomicLoad!(MemoryOrder.raw)(crProd);
                crDesc[cp & (RING_SZ - 1)] = d.addr;
                atomicStore!(MemoryOrder.rel)(crProd, cp + 1);
                tc += 1;
                count += 1;
            }
            atomicStore!(MemoryOrder.rel)(txCons, tc);
            return count;
        }
    }

    private ulong synthClockNs() @trusted @nogc nothrow
    {
        return 42_000_000UL;
    }

    private struct DirectCap
    {
        size_t seen;
        ubyte[64] last;
        size_t lastLen;
        bool stopAtOne;
    }

    private bool directCapSink(void* ctx, const(ubyte)[] frame, ulong tsNs, bool hwCsumValid) @trusted @nogc nothrow
    {
        auto c = cast(DirectCap*) ctx;
        assert(!hwCsumValid && tsNs == 42_000_000UL);
        c.seen += 1;
        c.lastLen = frame.length;
        if (frame.length <= c.last.length)
            c.last[0 .. frame.length] = frame[];
        return !c.stopAtOne;
    }

    private size_t buildXdpTestTcpFrame(const ref ubyte[6] dstMac, const ref ubyte[6] srcMac,
            const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, ushort srcPort,
            ushort dstPort, uint seq, uint ack, ubyte flags, ushort window,
            const(ubyte)[] payload, ubyte[] frame) pure
    {
        immutable size_t tcpLen = TCP_HLEN_MIN + payload.length;
        immutable size_t totalLen = IPV4_HLEN_MIN + tcpLen;
        immutable size_t frameLen = ETH_HLEN + totalLen;
        if (frame.length < frameLen)
            return 0;
        EthHeader eth;
        eth.dstMac = dstMac;
        eth.srcMac = srcMac;
        eth.etherType(ETH_P_IP);
        Ipv4Header ip;
        ip.setVersionIhl(4, 5);
        ip.totalLength(cast(ushort) totalLen);
        ip.ttl = 64;
        ip.protocol = IPPROTO_TCP;
        ip.srcAddr = srcIp;
        ip.dstAddr = dstIp;
        TcpHeader th;
        th.srcPort(srcPort);
        th.dstPort(dstPort);
        th.seqNum(seq);
        th.ackNum(ack);
        th.setDataOffset(5);
        th.flags = flags;
        th.window(window);
        th.checksum(0);
        th.urgentPtr(0);
        auto fs = MutPacketSlice(frame[0 .. frameLen]);
        if (!writeEthHeader(fs, eth) || !writeIpv4Header(fs, ip))
            return 0;
        immutable size_t tcpOff = ETH_HLEN + IPV4_HLEN_MIN;
        auto ts = MutPacketSlice(frame[tcpOff .. tcpOff + tcpLen]);
        if (!writeTcpHeader(ts, th) || !ts.writeBytes(payload))
            return 0;
        writeU16BE(frame[tcpOff + 16 .. tcpOff + 18], tcpChecksum(srcIp, dstIp,
                frame[tcpOff .. tcpOff + tcpLen]));
        writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12],
                internetChecksum(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));
        return frameLen;
    }

    @("AfXdpConfig validation and UAPI layout")
    unittest
    {
        AfXdpConfig cfg;
        assert(cfg.isValid());
        cfg.frameSize = 1500;
        assert(!cfg.isValid());
        cfg.frameSize = 4096;
        cfg.numFrames = 63;
        assert(!cfg.isValid());
        cfg.numFrames = 64;
        cfg.rxRingSize = 17;
        assert(!cfg.isValid());
        cfg.rxRingSize = 16;
        cfg.headroom = 2048;
        assert(!cfg.isValid());
        cfg.headroom = 256;
        assert(cfg.isValid());
        assert(isFallbackBindErrno(EOPNOTSUPP));
        assert(isFallbackBindErrno(EINVAL));
        assert(!isFallbackBindErrno(EAGAIN));
        assert(isTransientKickErrno(EAGAIN));
        assert(isTransientKickErrno(ENOBUFS));
    }

    @("AfXdpQueue: synthetic wraparound, headroom recycling, and zero frame leaks")
    @trusted unittest
    {
        auto sr = cast(SynthRings*) malloc(SynthRings.sizeof);
        assert(sr !is null);
        scope (exit)
            free(sr);
        memset(sr, 0, SynthRings.sizeof);

        AfXdpQueue q;
        sr.attach(q, 128);
        scope (exit)
            q.close();

        assert(q.accountedFrameCount() == SynthRings.FRAMES);
        assert(q.fillCount() == SynthRings.RING_SZ);
        assert(!q.supportsChecksumOffload() && !q.supportsSegmentOffload());

        // Inject 2 RX frames: consume 1 via pollRxDirect (early stop), 1 via pollRx.
        static immutable ubyte[6] p1 = [1, 2, 3, 4, 5, 6];
        static immutable ubyte[5] p2 = [10, 20, 30, 40, 50];
        sr.injectRx(p1[]);
        sr.injectRx(p2[]);

        DirectCap cap;
        cap.stopAtOne = true;
        assert(q.pollRxDirect(&directCapSink, &cap, 8) == 1);
        assert(cap.seen == 1 && cap.lastLen == 6 && cap.last[0 .. 6] == p1[]);
        assert(q.accountedFrameCount() == SynthRings.FRAMES);

        assert(q.pollRx(8) == 1);
        ubyte[64] rxOut;
        size_t rxLen;
        ulong rxTs;
        bool hwCsum;
        assert(q.recvPacketChecked(rxOut[], rxLen, rxTs, hwCsum));
        assert(rxLen == 5 && rxOut[0 .. 5] == p2[] && !hwCsum && rxTs == 42_000_000UL);
        assert(q.accountedFrameCount() == SynthRings.FRAMES);

        // Transmit 200 frames over a 32-slot ring (6+ full wraparounds).
        ubyte[64][32] sinkBuf;
        ubyte[][32] sinkSlices;
        size_t[32] sinkLens;
        foreach (i; 0 .. 32)
            sinkSlices[i] = sinkBuf[i][];

        ubyte[16] txPkt;
        foreach (iter; 0 .. 200)
        {
            txPkt[0] = cast(ubyte)(iter & 0xFF);
            txPkt[1] = cast(ubyte)((iter >> 8) & 0xFF);
            assert(q.stageTxBatched(txPkt[]));
            assert(q.accountedFrameCount() == SynthRings.FRAMES);
            if ((iter & 7) == 7)
            {
                immutable size_t f = q.flushAllTx();
                assert(f == 8);
                assert(sr.drainTxAndComplete(sinkSlices[], sinkLens[]) == 8);
                assert(sinkLens[7] == 16 && sinkBuf[7][0] == txPkt[0]);
                assert(q.reclaimCompletions() == 8);
                assert(q.txInFlight() == 0);
                assert(q.accountedFrameCount() == SynthRings.FRAMES);
            }
        }
        assert(q.txPending() == 0);
        assert(q.txInFlight() == 0);
        assert(q.accountedFrameCount() == SynthRings.FRAMES);
    }

    @("AfXdpQueue: integrates with SocketShardT.pumpQueue and FfmShardOpsT")
    @trusted unittest
    {
        static immutable ubyte[4] GUEST_IP = [10, 99, 0, 2];
        static immutable ubyte[4] PEER_IP = [10, 99, 0, 1];
        static immutable ubyte[4] NETMASK = [255, 255, 255, 0];
        static immutable ubyte[6] GUEST_MAC = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        static immutable ubyte[6] PEER_MAC = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];

        auto sr = cast(SynthRings*) malloc(SynthRings.sizeof);
        assert(sr !is null);
        scope (exit)
            free(sr);
        memset(sr, 0, SynthRings.sizeof);

        AfXdpQueue q;
        sr.attach(q);
        scope (exit)
            q.close();

        alias Ops = FfmShardOpsT!TestLimits;
        auto sh = cast(SocketShardT!TestLimits*) malloc(SocketShardT!TestLimits.sizeof);
        assert(sh !is null);
        scope (exit)
            free(sh);
        memset(sh, 0, SocketShardT!TestLimits.sizeof);

        Ipv4Config cfg;
        cfg.localIp = GUEST_IP;
        cfg.netmask = NETMASK;
        cfg.gateway = PEER_IP;
        cfg.localMac = GUEST_MAC;
        assert((*sh).init(0, 1, cfg));
        sh.stack.arp.update(PEER_IP, PEER_MAC, 1);

        immutable int lfd = Ops.socketTcp(*sh);
        assert(lfd >= 0);
        assert(Ops.bind(*sh, lfd, ipv4ToBe(GUEST_IP), 3000) == 0);
        assert(Ops.listen(*sh, lfd, 4) == 0);

        ubyte[256] wire;
        size_t n = buildXdpTestTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 45001, 3000,
                5000, 0, TCP_SYN, 4096, null, wire[]);
        assert(n > 0);
        sr.injectRx(wire[0 .. n]);
        assert(sh.pumpQueue(q, 10) == 0);

        ubyte[256][4] txOut;
        ubyte[][4] txSlices = [txOut[0][], txOut[1][], txOut[2][], txOut[3][]];
        size_t[4] txLens;
        assert(sr.drainTxAndComplete(txSlices[], txLens[]) == 1);
        PacketSlice ps = PacketSlice(txOut[0][ETH_HLEN + IPV4_HLEN_MIN .. txLens[0]]);
        TcpHeader synAck;
        assert(parseTcpHeader(ps, synAck) && synAck.isSyn() && synAck.isAck());
        immutable uint srvIsn = synAck.seqNum();

        n = buildXdpTestTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 45001, 3000,
                5001, srvIsn + 1, TCP_ACK, 4096, null, wire[]);
        sr.injectRx(wire[0 .. n]);
        static immutable ubyte[4] req = ['P', 'I', 'N', 'G'];
        n = buildXdpTestTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 45001, 3000,
                5001, srvIsn + 1, cast(ubyte)(TCP_ACK | TCP_PSH), 4096, req[], wire[]);
        sr.injectRx(wire[0 .. n]);
        assert(sh.pumpQueue(q, 11) == 0);

        uint peerIpBe;
        int peerPort;
        immutable int cfd = Ops.accept(*sh, lfd, &peerIpBe, &peerPort);
        assert(cfd >= 0 && peerIpBe == ipv4ToBe(PEER_IP) && peerPort == 45001);
        ubyte[16] rxBuf;
        assert(Ops.recv(*sh, cfd, rxBuf.ptr, rxBuf.length) == 4);
        assert(rxBuf[0 .. 4] == req[]);

        static immutable ubyte[4] rsp = ['P', 'O', 'N', 'G'];
        assert(Ops.send(*sh, q, cfd, rsp.ptr, rsp.length, 12, 1) == 4);
        assert(Ops.close(*sh, q, cfd, 13) == 0);
        sr.drainTxAndComplete(txSlices[], txLens[]);
        q.reclaimCompletions();
        assert(q.accountedFrameCount() == SynthRings.FRAMES);
    }

    @("AfXdpQueue: XskTxMetadata offload hints and multi-chunk SG jumbo frames")
    @trusted unittest
    {
        auto sr = cast(SynthRings*) malloc(SynthRings.sizeof);
        assert(sr !is null);
        scope (exit)
            free(sr);
        memset(sr, 0, SynthRings.sizeof);

        // 1. Metadata active: XskTxMetadata written at pktAddr - 16 with XDP_TX_METADATA.
        AfXdpQueue q;
        sr.attach(q, 0, true, true);
        scope (exit)
            q.close();
        assert(q.txMetadataActive() && q.supportsChecksumOffload() && q.sgActive());

        ubyte[64] small;
        foreach (i; 0 .. small.length)
            small[i] = cast(ubyte) i;
        assert(q.stageTxMarked(small[], true, 34, 16));
        assert(q.flushAllTx() == 1);
        immutable uint tslot = (atomicLoad!(MemoryOrder.acq)(sr.txProd) - 1) & (SynthRings.RING_SZ - 1);
        immutable XdpDesc td = sr.txDesc[tslot];
        assert((td.options & XDP_TX_METADATA) != 0);
        assert((td.options & XDP_PKT_CONTD) == 0);
        auto md = cast(const(XskTxMetadata)*)(sr.umem.ptr + cast(size_t)(td.addr - XskTxMetadata.sizeof));
        assert(md.flags == XDP_TXMD_FLAGS_CHECKSUM);
        assert(md.csum_start == 34 && md.csum_offset == 16);
        ubyte[64] tmpOut;
        ubyte[][1] tmpSlices = [tmpOut[]];
        size_t[1] tmpLens;
        assert(sr.drainTxAndComplete(tmpSlices[], tmpLens[]) == 1);
        assert(q.reclaimCompletions() == 1);
        assert(q.accountedFrameCount() == SynthRings.FRAMES);

        // 2. Multi-chunk SG TX for a 4200 B jumbo frame (FRAME_SZ=2048, headroom=16 -> 2032 B/chunk -> 3 chunks).
        ubyte[4200] jumbo;
        foreach (i; 0 .. jumbo.length)
            jumbo[i] = cast(ubyte)((i * 37) & 0xFF);
        assert(q.stageTxMarked(jumbo[], true, 34, 16));
        assert(q.txPending() == 3);
        assert(q.flushAllTx() == 3);

        immutable uint tp = atomicLoad!(MemoryOrder.acq)(sr.txProd);
        uint tc = atomicLoad!(MemoryOrder.raw)(sr.txCons);
        assert(tp - tc == 3);
        size_t reasm = 0;
        ubyte[4200] gotTx;
        foreach (ci; 0 .. 3)
        {
            immutable XdpDesc d = sr.txDesc[tc & (SynthRings.RING_SZ - 1)];
            if (ci == 0)
                assert((d.options & XDP_TX_METADATA) != 0 && (d.options & XDP_PKT_CONTD) != 0);
            else if (ci == 1)
                assert((d.options & XDP_TX_METADATA) == 0 && (d.options & XDP_PKT_CONTD) != 0);
            else
                assert((d.options & XDP_TX_METADATA) == 0 && (d.options & XDP_PKT_CONTD) == 0);
            gotTx[reasm .. reasm + d.len] = sr.umem[cast(size_t) d.addr .. cast(size_t)(d.addr + d.len)];
            reasm += d.len;
            immutable uint cp = atomicLoad!(MemoryOrder.raw)(sr.crProd);
            sr.crDesc[cp & (SynthRings.RING_SZ - 1)] = d.addr;
            atomicStore!(MemoryOrder.rel)(sr.crProd, cp + 1);
            tc += 1;
        }
        atomicStore!(MemoryOrder.rel)(sr.txCons, tc);
        assert(reasm == jumbo.length && gotTx[] == jumbo[]);
        assert(q.reclaimCompletions() == 3);
        assert(q.accountedFrameCount() == SynthRings.FRAMES);

        // 3. Multi-chunk SG RX reassembly via recvPacketChecked (3 chunks -> 4200 B).
        foreach (ci; 0 .. 3)
        {
            immutable size_t off = ci * 1500;
            immutable size_t take = (jumbo.length - off) < 1500 ? (jumbo.length - off) : 1500;
            immutable uint fc = atomicLoad!(MemoryOrder.raw)(sr.frCons);
            immutable ulong addr = sr.frDesc[fc & (SynthRings.RING_SZ - 1)];
            atomicStore!(MemoryOrder.raw)(sr.frCons, fc + 1);
            sr.umem[cast(size_t) addr .. cast(size_t) addr + take] = jumbo[off .. off + take];
            immutable uint rp = atomicLoad!(MemoryOrder.raw)(sr.rxProd);
            sr.rxDesc[rp & (SynthRings.RING_SZ - 1)] = XdpDesc(addr, cast(uint) take,
                    ci < 2 ? XDP_PKT_CONTD : 0);
            atomicStore!(MemoryOrder.rel)(sr.rxProd, rp + 1);
        }
        assert(q.pollRx(8) == 3);
        ubyte[9216] rxJumbo;
        size_t rxLen;
        ulong rxTs;
        bool hwCsum;
        assert(q.recvPacketChecked(rxJumbo[], rxLen, rxTs, hwCsum));
        assert(rxLen == jumbo.length && rxJumbo[0 .. rxLen] == jumbo[]);
        assert(q.accountedFrameCount() == SynthRings.FRAMES);

        // 4. Fallback without metadata or SG rejects oversized frames and leaves options == 0.
        q.close();
        sr.attach(q, 0, false, false);
        assert(!q.txMetadataActive() && !q.supportsChecksumOffload() && !q.sgActive());
        assert(!q.stageTxMarked(jumbo[], true, 34, 16));
        assert(q.stageTxMarked(small[], true, 34, 16));
        assert(q.flushAllTx() == 1);
        immutable uint tslot2 = (atomicLoad!(MemoryOrder.acq)(sr.txProd) - 1) & (SynthRings.RING_SZ - 1);
        assert(sr.txDesc[tslot2].options == 0);

        // Synthetic and closed queues return false from readStatistics.
        XdpStatistics xst;
        assert(!q.readStatistics(xst));
        q.close();
        assert(!q.readStatistics(xst));
    }

    @("af_xdp: Generic Netlink family ID and XSK feature reply parsers")
    unittest
    {
        // CTRL_CMD_NEWFAMILY with CTRL_ATTR_FAMILY_ID = 0x0023.
        ubyte[28] famMsg;
        writeU32LE(famMsg[], 0, 28);
        writeU16LE(famMsg[], 4, GENL_ID_CTRL);
        famMsg[16] = 1; // CTRL_CMD_NEWFAMILY
        writeU16LE(famMsg[], 20, 6);
        writeU16LE(famMsg[], 22, CTRL_ATTR_FAMILY_ID);
        writeU16LE(famMsg[], 24, 0x0023);
        ushort famId = 0;
        assert(parseGenlFamilyId(famMsg[], famId) && famId == 0x0023);

        // NLMSG_ERROR must be rejected.
        writeU16LE(famMsg[], 4, NLMSG_ERROR);
        assert(!parseGenlFamilyId(famMsg[], famId));

        // NETDEV_CMD_DEV_GET with 64-bit NETDEV_A_DEV_XSK_FEATURES = TX_CHECKSUM.
        ubyte[32] featMsg;
        writeU32LE(featMsg[], 0, 32);
        writeU16LE(featMsg[], 4, 0x0023);
        featMsg[16] = NETDEV_CMD_DEV_GET;
        writeU16LE(featMsg[], 20, 12);
        writeU16LE(featMsg[], 22, NETDEV_A_DEV_XSK_FEATURES);
        writeU32LE(featMsg[], 24, cast(uint) NETDEV_XSK_FLAGS_TX_CHECKSUM);
        writeU32LE(featMsg[], 28, 0);
        ulong feats = 0;
        assert(parseNetdevXskFeaturesReply(featMsg[], feats));
        assert((feats & NETDEV_XSK_FLAGS_TX_CHECKSUM) != 0);

        // 32-bit attribute form also decodes cleanly.
        ubyte[28] feat32;
        writeU32LE(feat32[], 0, 28);
        writeU16LE(feat32[], 4, 0x0023);
        feat32[16] = NETDEV_CMD_DEV_GET;
        writeU16LE(feat32[], 20, 8);
        writeU16LE(feat32[], 22, NETDEV_A_DEV_XSK_FEATURES);
        writeU32LE(feat32[], 24, 1u);
        assert(parseNetdevXskFeaturesReply(feat32[], feats) && feats == 1UL);
        assert((feats & NETDEV_XSK_FLAGS_TX_CHECKSUM) == 0);
    }
}
