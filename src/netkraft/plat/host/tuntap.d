/// Linux interface bindings for the host platform (tickets 890759119f,
/// 940513cdd2).
///
/// Moved here from the Phase 7 harness (ticket 729b145583) so the
/// runner, the sample server, and any host app share one binding.
///
/// druntime ships no Linux tuntap bindings, so this module declares
/// the interface locally, following the project precedent for C
/// interfaces that the runtime does not expose. Frames cross the fd as
/// bare Ethernet frames: IFF_NO_PI removes the 10-byte Linux
/// packet-info header, so one read or write carries exactly one frame.
/// The raw path added here follows the same one-frame rule.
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

/// Raw-interface bindings for the host platform [Ticket 940513cdd2].
///
/// A raw device is an AF_PACKET SOCK_RAW socket bound to one existing
/// interface. It sees every frame the NIC receives (the interface is
/// set IFF_PROMISC) and sends frames the stack built itself, with the
/// kernel IP stack removed from the path. This is the in-guest
/// transport: a minimal initramfs has no /dev/net/tun tooling and no
/// bridge modules, so NetKraft claims the virtio interface directly.
/// Frames cross the fd as bare Ethernet frames, one per read or
/// write, matching the TAP binding.
///
/// A packet socket reads frames before the kernel completes any
/// checksum offload, so inbound frames can carry a deferred transport
/// checksum. The raw path repairs those frames on receive through
/// netkraft.plat.host.raw_rx [Ticket 5e6d6ed0e7]. Interfaces that put
/// full checksums on the wire (ethtool -K rigs, QEMU virtio-net with
/// the offloads negotiated away) need no repair, and valid frames pass
/// through untouched.

/// Socket constants (numeric values from <bits/socket.h>; declared
/// here because the TAP path keeps this module dependency-free).
enum int AF_INET = 2;
enum int AF_PACKET = 17;
enum int SOCK_DGRAM = 2;
enum int SOCK_RAW = 3;

/// htons(ETH_P_ALL = 0x0003): receive every ethertype. The value is
/// pre-swapped for little-endian machines (x86-64 is the only
/// supported host target).
enum ushort ETH_P_ALL_BE = 0x0300;

/// Interface ioctl numbers, IFREQ form (<linux/ioctl.h>).
enum c_ulong SIOCGIFINDEX = 0x8933;
enum c_ulong SIOCGIFFLAGS = 0x8913;
enum c_ulong SIOCSIFFLAGS = 0x8914;
enum c_ulong SIOCGIFHWADDR = 0x8927;

/// ifreq flags for the raw path: the interface must be running, and
/// promiscuous so frames for the stack's own MAC reach the socket.
enum ushort IFF_UP = 0x0001;
enum ushort IFF_PROMISC = 0x100;

// struct sockaddr_ll (linux/if_packet.h): family, protocol (BE), index,
// hardware type, packet type, address length, 8-byte hardware address.
private struct SockAddrLl
{
    ushort sll_family;
    ushort sll_protocol;
    int sll_ifindex;
    ushort sll_hatype;
    ubyte sll_pkttype;
    ubyte sll_halen;
    ubyte[8] sll_addr;
}

extern (C) private int socket(int domain, int type, int protocol);
extern (C) private int bind(int fd, const(void)* addr, uint len);

/// Reads a little-endian 32-bit integer from a byte window.
private uint leU32(const(ubyte[]) b) pure @nogc nothrow
{
    return b[0] | b[1] << 8 | b[2] << 16 | b[3] << 24;
}

/// Opens the named interface as a raw frame source and sink. The
/// interface is set IFF_UP | IFF_PROMISC first (needs CAP_NET_ADMIN).
/// Returns a descriptor >= 0, or -1 with errno set.
@trusted int openRaw(const char[] name) // C syscalls with checked use
{
    if (name.length == 0 || name.length > IFNAMSIZ_MAX)
    {
        errno = EINVAL;
        return -1;
    }
    // A throwaway INET datagram socket carries the interface ioctls.
    const int ctl = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctl < 0)
        return -1;
    IfReq ifr = IfReq.init;
    foreach (k, c; name)
        ifr.ifr_name[k] = cast(ubyte) c;
    if (ioctl(ctl, SIOCGIFINDEX, &ifr) != 0)
    {
        immutable int saved = errno;
        close(ctl);
        errno = saved;
        return -1;
    }
    immutable int ifindex = cast(int) leU32(ifr.ifr_union[0 .. 4]);
    ifr = IfReq.init;
    foreach (k, c; name)
        ifr.ifr_name[k] = cast(ubyte) c;
    if (ioctl(ctl, SIOCGIFFLAGS, &ifr) != 0)
    {
        immutable int saved = errno;
        close(ctl);
        errno = saved;
        return -1;
    }
    immutable ushort want = cast(ushort)(
            ifr.ifr_union[0] | ifr.ifr_union[1] << 8 | IFF_UP | IFF_PROMISC);
    ifr.ifr_union[0] = cast(ubyte)(want & 0xFF);
    ifr.ifr_union[1] = cast(ubyte)(want >> 8);
    immutable int flagsRc = ioctl(ctl, SIOCSIFFLAGS, &ifr);
    immutable int flagsErr = errno;
    close(ctl);
    if (flagsRc != 0)
    {
        errno = flagsErr;
        return -1;
    }
    const int fd = socket(AF_PACKET, SOCK_RAW, cast(int) ETH_P_ALL_BE);
    if (fd < 0)
        return -1;
    SockAddrLl sll;
    sll.sll_family = cast(ushort) AF_PACKET;
    sll.sll_protocol = ETH_P_ALL_BE;
    sll.sll_ifindex = ifindex;
    if (bind(fd, &sll, cast(uint) SockAddrLl.sizeof) != 0)
    {
        immutable int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

/// Reads the six-byte hardware address of the named interface. On
/// failure returns false with errno set. The raw path uses this so the
/// stack answers for the address the peer network already knows.
@trusted bool hwAddress(const char[] name, out ubyte[6] mac) // C syscalls with checked use
{
    if (name.length == 0 || name.length > IFNAMSIZ_MAX)
    {
        errno = EINVAL;
        return false;
    }
    const int ctl = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctl < 0)
        return false;
    IfReq ifr = IfReq.init;
    foreach (k, c; name)
        ifr.ifr_name[k] = cast(ubyte) c;
    immutable int rc = ioctl(ctl, SIOCGIFHWADDR, &ifr);
    immutable int saved = errno;
    close(ctl);
    if (rc != 0)
    {
        errno = saved;
        return false;
    }
    // ifr_hwaddr is a sockaddr: two family bytes, then the address.
    mac = ifr.ifr_union[2 .. 8];
    return true;
}

/// Sets O_NONBLOCK on fd. Returns false with errno set on failure.
@trusted bool setNonBlocking(int fd) // C fcntl with checked use
{
    int cur = fcntl(fd, F_GETFL);
    if (cur < 0)
        return false;
    return fcntl(fd, F_SETFL, cur | O_NONBLOCK) == 0;
}

/// Reads one frame from a nonblocking tap, raw socket, or socketpair
/// descriptor. Returns the frame length, 0 when nothing is readable
/// (EAGAIN), or -1 on a hard error. Retries on EINTR.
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

/// Writes one complete frame. TAP (IFF_NO_PI), AF_PACKET SOCK_RAW and
/// SOCK_DGRAM preserve message boundaries, so a partial or zero-byte
/// write fails instead of splitting the frame or looping. A bound
/// packet socket takes the egress interface from bind(), so write()
/// needs no destination address. Retries only on EINTR.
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
    // struct sockaddr_ll is 20 bytes with natural alignment, and the
    // ioctl numbers must match the IFREQ form of <linux/ioctl.h>.
    static assert(SockAddrLl.sizeof == 20);
    static assert(SIOCGIFINDEX == 0x8933 && SIOCGIFFLAGS == 0x8913 && SIOCSIFFLAGS == 0x8914);
    // An over-long name is rejected before any syscall.
    errno = 0;
    assert(openRaw("this-name-is-far-too-long-for-ifnamsiz") == -1);
    assert(errno == EINVAL);
}
