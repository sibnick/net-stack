/// TAP device bindings for the host platform (ticket 890759119f).
///
/// Moved here from the Phase 7 harness (ticket 729b145583) so the
/// runner, the sample server, and any host app share one binding.
///
/// druntime ships no Linux tuntap bindings, so this module declares
/// the interface locally, following the project precedent for C
/// interfaces that the runtime does not expose. Frames cross the fd as
/// bare Ethernet frames: IFF_NO_PI removes the 10-byte Linux
/// packet-info header, so one read or write carries exactly one frame.
module netkraft.plat.host.tuntap;

import core.stdc.config : c_ulong;
import core.stdc.errno : errno, EINTR, EAGAIN, EWOULDBLOCK, EINVAL;
import core.sys.posix.fcntl : open, O_RDWR, O_CLOEXEC, O_NONBLOCK, F_SETFL, F_GETFL, fcntl;
import core.sys.posix.unistd : read, write, close;

@safe @nogc nothrow:

/// Path to the tun/tap multiplexor device.
enum string TUN_DEVICE_PATH = "/dev/net/tun";

/// ifreq flags: L2 Ethernet mode, no packet-info header.
enum uint IFF_TAP = 0x0002;
enum uint IFF_NO_PI = 0x1000;

/// _IOW('T', 202, int): attach the descriptor to a named TAP interface.
enum c_ulong TUNSETIFF = 0x4004_54CAUL;

/// Largest interface name the kernel accepts (IFNAMSIZ minus the NUL).
enum size_t IFNAMSIZ_MAX = 15;

// struct ifreq: char ifr_name[16]; union field at offset 16. The union
// is a raw byte window here; ifr_flags is the first short in host order.
private struct IfReq
{
    ubyte[16] ifr_name;
    ubyte[24] ifr_union;
}

extern (C) private int ioctl(int fd, c_ulong request, void* arg);

/// Opens name in TAP mode and returns a descriptor >= 0. On failure
/// returns -1 with errno set. The caller owns the descriptor.
@trusted int openTap(const char[] name) // C syscalls with checked use
{
    if (name.length == 0 || name.length > IFNAMSIZ_MAX)
    {
        errno = EINVAL;
        return -1;
    }
    int fd = open(TUN_DEVICE_PATH.ptr, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return -1;
    IfReq ifr = IfReq.init;
    foreach (k, c; name)
        ifr.ifr_name[k] = cast(ubyte) c;
    immutable ushort flags = cast(ushort)(IFF_TAP | IFF_NO_PI);
    ifr.ifr_union[0] = cast(ubyte)(flags & 0xFF); // x86-64 little-endian
    ifr.ifr_union[1] = cast(ubyte)(flags >> 8);
    if (ioctl(fd, TUNSETIFF, &ifr) != 0)
    {
        immutable int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

/// Sets O_NONBLOCK on fd. Returns false with errno set on failure.
@trusted bool setNonBlocking(int fd) // C fcntl with checked use
{
    int cur = fcntl(fd, F_GETFL);
    if (cur < 0)
        return false;
    return fcntl(fd, F_SETFL, cur | O_NONBLOCK) == 0;
}

/// Reads one frame from a nonblocking tap or socketpair descriptor.
/// Returns the frame length, 0 when nothing is readable (EAGAIN), or
/// -1 on a hard error. Retries on EINTR.
@trusted ptrdiff_t readFrame(int fd, ubyte[] buf) // C read with checked use
{
    while (true)
    {
        ptrdiff_t n = read(fd, buf.ptr, buf.length);
        if (n >= 0)
            return n;
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return 0; // nonblocking descriptor drained of frames
        return -1;
    }
}

/// Writes one complete frame. TAP (IFF_NO_PI) and SOCK_DGRAM preserve
/// message boundaries, so a partial or zero-byte write fails instead
/// of splitting the frame or looping. Retries only on EINTR.
@trusted bool writeFrame(int fd, const(ubyte)[] frame) // C write with checked use
{
    if (frame.length == 0)
        return true;
    while (true)
    {
        ptrdiff_t n = write(fd, frame.ptr, frame.length);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return false;
        }
        return cast(size_t) n == frame.length;
    }
}

unittest
{
    // The TUNSETIFF encoding must match <linux/if_tun.h>:
    // _IOW('T', 202, int) = dir write(1)<<30 | size 4<<16 | 'T'<<8 | 202.
    static assert(TUNSETIFF == (0x4000_0000UL | (4UL << 16) | ('T' << 8) | 202UL));
    static assert(IfReq.sizeof == 40);
}
