/// Low-overhead libpcap frame capture writer for HostShardRuntime.
///
/// Uses a spinlock-guarded 64 KiB buffer and writes standard Ethernet libpcap
/// files (magic 0xa1b2c3d4, v2.4, DLT_EN10MB). Bounded by snaplen and maxBytes.
module netkraft.plat.host.pcap_tap;

import core.atomic : MemoryOrder, atomicStore, cas;
import core.stdc.errno : errno, EINTR;
import core.sys.posix.fcntl : O_CLOEXEC, O_CREAT, O_TRUNC, O_WRONLY, open;
import core.sys.posix.unistd : posixClose = close, write;

@safe @nogc nothrow:

/// Standard libpcap global header constants (little-endian microsecond format).
enum uint PCAP_MAGIC = 0xA1B2C3D4u;
enum ushort PCAP_VERSION_MAJOR = 2;
enum ushort PCAP_VERSION_MINOR = 4;
enum uint PCAP_LINKTYPE_ETHERNET = 1u;
enum size_t PCAP_GLOBAL_HDR_LEN = 24;
enum size_t PCAP_REC_HDR_LEN = 16;
enum uint PCAP_DEFAULT_SNAPLEN = 2048;
enum uint PCAP_MIN_SNAPLEN = 64;
enum uint PCAP_MAX_SNAPLEN = 9216;
enum ulong PCAP_DEFAULT_MAX_BYTES = 64UL * 1024UL * 1024UL;
private enum size_t PCAP_BUF_CAP = 65_536;

private void writeU16LE(ubyte[] dst, size_t off, ushort v) pure
{
    dst[off] = cast(ubyte)(v & 0xFF);
    dst[off + 1] = cast(ubyte)((v >> 8) & 0xFF);
}

private void writeU32LE(ubyte[] dst, size_t off, uint v) pure
{
    dst[off] = cast(ubyte)(v & 0xFF);
    dst[off + 1] = cast(ubyte)((v >> 8) & 0xFF);
    dst[off + 2] = cast(ubyte)((v >> 16) & 0xFF);
    dst[off + 3] = cast(ubyte)((v >> 24) & 0xFF);
}

private extern (C) int sched_yield() @nogc nothrow;

/// Thread-safe buffered libpcap writer (-betterC, zero heap allocation).
struct PcapTap
{
@safe @nogc nothrow:
    private int fd_ = -1;
    private uint snaplen_ = PCAP_DEFAULT_SNAPLEN;
    private ulong maxBytes_ = PCAP_DEFAULT_MAX_BYTES;
    private ulong writtenBytes_;
    private ulong captured_;
    private ulong dropped_;
    private shared uint lock_;
    private ubyte[PCAP_BUF_CAP] buf_;
    private size_t bufUsed_;
    private bool active_;
    private bool writeErr_;

    private void lock() @trusted
    {
        uint spins = 0;
        while (!cas(&lock_, 0u, 1u))
        {
            spins += 1;
            if (spins >= 64)
            {
                sched_yield();
                spins = 0;
            }
        }
    }

    private void unlock() @trusted
    {
        atomicStore!(MemoryOrder.rel)(lock_, 0u);
    }

    private bool flushLocked() @trusted
    {
        size_t off = 0;
        while (off < bufUsed_ && fd_ >= 0)
        {
            immutable ptrdiff_t n = write(fd_, buf_.ptr + off, bufUsed_ - off);
            if (n < 0)
            {
                if (errno == EINTR)
                    continue;
                writeErr_ = true;
                active_ = false;
                bufUsed_ = 0;
                return false;
            }
            if (n == 0)
            {
                writeErr_ = true;
                active_ = false;
                bufUsed_ = 0;
                return false;
            }
            off += cast(size_t) n;
        }
        bufUsed_ = 0;
        return true;
    }

    /// Opens path and writes the 24-byte libpcap global header.
    bool open(const(char)[] path, uint snaplen = PCAP_DEFAULT_SNAPLEN,
            ulong maxBytes = PCAP_DEFAULT_MAX_BYTES) @trusted
    {
        close();
        if (path.length == 0 || path.length >= 256)
            return false;
        char[256] cPath;
        cPath[0 .. path.length] = path[];
        cPath[path.length] = '\0';

        immutable int fd = .open(cPath.ptr, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0x1A4);
        if (fd < 0)
            return false;

        if (snaplen < PCAP_MIN_SNAPLEN)
            snaplen = PCAP_MIN_SNAPLEN;
        else if (snaplen > PCAP_MAX_SNAPLEN)
            snaplen = PCAP_MAX_SNAPLEN;
        if (maxBytes < PCAP_GLOBAL_HDR_LEN)
            maxBytes = PCAP_GLOBAL_HDR_LEN;

        fd_ = fd;
        snaplen_ = snaplen;
        maxBytes_ = maxBytes;
        writtenBytes_ = PCAP_GLOBAL_HDR_LEN;
        captured_ = 0;
        dropped_ = 0;
        bufUsed_ = 0;
        atomicStore!(MemoryOrder.raw)(lock_, 0u);

        writeU32LE(buf_[0 .. PCAP_GLOBAL_HDR_LEN], 0, PCAP_MAGIC);
        writeU16LE(buf_[0 .. PCAP_GLOBAL_HDR_LEN], 4, PCAP_VERSION_MAJOR);
        writeU16LE(buf_[0 .. PCAP_GLOBAL_HDR_LEN], 6, PCAP_VERSION_MINOR);
        writeU32LE(buf_[0 .. PCAP_GLOBAL_HDR_LEN], 8, 0);
        writeU32LE(buf_[0 .. PCAP_GLOBAL_HDR_LEN], 12, 0);
        writeU32LE(buf_[0 .. PCAP_GLOBAL_HDR_LEN], 16, snaplen_);
        writeU32LE(buf_[0 .. PCAP_GLOBAL_HDR_LEN], 20, PCAP_LINKTYPE_ETHERNET);
        bufUsed_ = PCAP_GLOBAL_HDR_LEN;
        writeErr_ = false;
        active_ = true;
        return true;
    }

    /// Appends one Ethernet frame with timestamp tsNs (nanoseconds).
    void capture(const(ubyte)[] frame, ulong tsNs) @trusted
    {
        if (!active_ || frame.length == 0)
            return;

        immutable uint origLen = frame.length > uint.max ? uint.max : cast(uint) frame.length;
        immutable uint inclLen = origLen < snaplen_ ? origLen : snaplen_;
        immutable size_t recBytes = PCAP_REC_HDR_LEN + cast(size_t) inclLen;

        lock();
        scope (exit)
            unlock();

        if (!active_ || fd_ < 0)
            return;
        if (writtenBytes_ > maxBytes_ || recBytes > maxBytes_ - writtenBytes_)
        {
            dropped_ += 1;
            return;
        }
        if (recBytes > PCAP_BUF_CAP)
        {
            dropped_ += 1;
            return;
        }
        if (bufUsed_ + recBytes > PCAP_BUF_CAP)
        {
            if (!flushLocked())
            {
                dropped_ += 1;
                return;
            }
        }

        immutable uint tsSec = cast(uint)(tsNs / 1_000_000_000UL);
        immutable uint tsUsec = cast(uint)((tsNs % 1_000_000_000UL) / 1_000UL);
        writeU32LE(buf_[bufUsed_ .. bufUsed_ + PCAP_REC_HDR_LEN], 0, tsSec);
        writeU32LE(buf_[bufUsed_ .. bufUsed_ + PCAP_REC_HDR_LEN], 4, tsUsec);
        writeU32LE(buf_[bufUsed_ .. bufUsed_ + PCAP_REC_HDR_LEN], 8, inclLen);
        writeU32LE(buf_[bufUsed_ .. bufUsed_ + PCAP_REC_HDR_LEN], 12, origLen);
        bufUsed_ += PCAP_REC_HDR_LEN;
        buf_[bufUsed_ .. bufUsed_ + inclLen] = frame[0 .. inclLen];
        bufUsed_ += inclLen;
        writtenBytes_ += recBytes;
        captured_ += 1;
    }

    /// Flushes buffered records to disk.
    void flush() @trusted
    {
        if (!active_)
            return;
        lock();
        scope (exit)
            unlock();
        flushLocked();
    }

    /// Flushes remaining records and closes the file descriptor.
    void close() @trusted
    {
        if (fd_ < 0 && !active_)
            return;
        lock();
        active_ = false;
        if (bufUsed_ > 0)
            flushLocked();
        if (fd_ >= 0)
        {
            posixClose(fd_);
            fd_ = -1;
        }
        unlock();
    }

    /// Returns true while capture is active.
    bool isActive() const pure
    {
        return active_;
    }

    /// Returns total captured packet count.
    ulong capturedPackets() const pure
    {
        return captured_;
    }

    /// Returns total dropped packet count (exceeded maxBytes or write error).
    ulong droppedPackets() const pure
    {
        return dropped_;
    }

    /// Returns true after a write error stopped capture.
    bool hasWriteError() const pure
    {
        return writeErr_;
    }
}

version (unittest)
{
    import core.stdc.stdlib : calloc, free;
    import core.sys.posix.fcntl : O_RDONLY;
    import core.sys.posix.unistd : read, unlink;

    private uint readU32LE(const(ubyte)[] b, size_t off) pure
    {
        return cast(uint) b[off]
            | (cast(uint) b[off + 1] << 8)
            | (cast(uint) b[off + 2] << 16)
            | (cast(uint) b[off + 3] << 24);
    }

    private ushort readU16LE(const(ubyte)[] b, size_t off) pure
    {
        return cast(ushort)(cast(ushort) b[off] | (cast(ushort) b[off + 1] << 8));
    }

    @("PcapTap: global header, snaplen truncation, and maxBytes cap")
    @trusted unittest
    {
        static immutable string PATH = "/tmp/nk_pcap_tap_ut.pcap";
        auto tap = cast(PcapTap*) calloc(1, PcapTap.sizeof);
        assert(tap !is null);
        scope (exit)
        {
            unlink(PATH.ptr);
            free(tap);
        }

        // maxBytes holds global (24) + 1 record (16 + 64 = 80) = 104 bytes.
        assert(tap.open(PATH, 64, 104));
        assert(tap.isActive());

        ubyte[120] pkt;
        foreach (i; 0 .. pkt.length)
            pkt[i] = cast(ubyte) i;

        tap.capture(pkt[], 12_345_678_000UL);
        tap.capture(pkt[], 12_346_000_000UL); // dropped by maxBytes cap
        assert(tap.capturedPackets() == 1);
        assert(tap.droppedPackets() == 1);
        tap.close();
        assert(!tap.isActive());

        immutable int rfd = .open(PATH.ptr, O_RDONLY);
        assert(rfd >= 0);
        scope (exit)
            posixClose(rfd);
        ubyte[256] raw;
        immutable ptrdiff_t n = read(rfd, raw.ptr, raw.length);
        assert(n == 104);
        assert(readU32LE(raw[], 0) == PCAP_MAGIC);
        assert(readU16LE(raw[], 4) == 2 && readU16LE(raw[], 6) == 4);
        assert(readU32LE(raw[], 16) == 64);
        assert(readU32LE(raw[], 20) == PCAP_LINKTYPE_ETHERNET);
        assert(readU32LE(raw[], 24) == 12);
        assert(readU32LE(raw[], 28) == 345_678);
        assert(readU32LE(raw[], 32) == 64);
        assert(readU32LE(raw[], 36) == 120);
        assert(raw[40 .. 104] == pkt[0 .. 64]);
    }

    @("PcapTap: write error latches hasWriteError and stops capture")
    @trusted unittest
    {
        static immutable string PATH = "/tmp/nk_pcap_tap_err_ut.pcap";
        auto tap = cast(PcapTap*) calloc(1, PcapTap.sizeof);
        assert(tap !is null);
        scope (exit)
        {
            unlink(PATH.ptr);
            free(tap);
        }

        assert(tap.open(PATH, 64, 1024 * 1024));
        // Close the underlying fd to force EBADF on the next flush.
        posixClose(tap.fd_);
        tap.flush();
        assert(tap.hasWriteError());
        assert(!tap.isActive());
        ubyte[64] pkt;
        tap.capture(pkt[], 1_000_000_000UL);
        assert(tap.capturedPackets() == 0);
    }
}
