/// Frame devices for the host platform (ticket 890759119f).
///
/// A device carries Ethernet frames in and out of the stack with two
/// independent descriptors. A TAP interface uses one descriptor for
/// both directions and reaches real peers. A loopback device is an
/// AF_UNIX datagram pair: every frame written to txFd becomes
/// readable from rxFd, so the stack talks to itself with no network
/// privileges and no podman. SOCK_DGRAM keeps frame boundaries,
/// matching the one-read-one-frame rule of the TAP binding.
module netkraft.plat.host.device;

import core.stdc.errno : errno, EINVAL;
import core.sys.posix.fcntl : fcntl, F_SETFD, FD_CLOEXEC;
import core.sys.posix.sys.socket : socketpair, AF_UNIX, SOCK_DGRAM;
import core.sys.posix.unistd : close;
import netkraft.plat.host.tuntap;

version (linux)
    private enum int NK_SOCK_CLOEXEC = 0x80000;
else
    private enum int NK_SOCK_CLOEXEC = 0;

    @safe @nogc nothrow:

    private alias closeFd = close;

/// How a device carries frames.
enum DeviceKind
{
    tap, /// A Linux TAP interface: real traffic with host peers.
    raw, /// An AF_PACKET socket on a live interface: the kernel IP
    /// stack is bypassed [Ticket 940513cdd2].
    loopback, /// A socketpair: frames return to the stack itself.
}

/// An opened frame device. The owner closes it with close().
struct NetDevice
{
@safe @nogc nothrow:
    int rxFd = -1; /// poll() and readFrame() use this descriptor.
    int txFd = -1; /// writeFrame() uses this descriptor.
    DeviceKind kind;

    /// Releases both descriptors. Safe to call twice.
    void close()
    {
        // A tap carries both directions on one descriptor; close it once.
        immutable bool sharedFd = rxFd == txFd;
        if (txFd >= 0)
        {
            closeFd(txFd);
            txFd = -1;
        }
        if (rxFd >= 0 && !sharedFd)
            closeFd(rxFd);
        rxFd = -1;
    }
}

/// Opens name as a TAP interface in nonblocking mode. On failure
/// returns false with errno set (missing /dev/net/tun or no
/// CAP_NET_ADMIN).
bool openTapDevice(ref NetDevice dev, const char[] name)
{
    const int fd = openTap(name);
    if (fd < 0)
        return false;
    if (!setNonBlocking(fd))
    {
        immutable int saved = errno;
        closeFd(fd);
        errno = saved;
        return false;
    }
    dev.close();
    dev.rxFd = fd;
    dev.txFd = fd;
    dev.kind = DeviceKind.tap;
    return true;
}

/// Opens name as a raw AF_PACKET device in nonblocking mode. The
/// interface must exist and be administratively settable; needs
/// CAP_NET_ADMIN for IFF_PROMISC and CAP_NET_RAW for the socket.
/// On failure returns false with errno set.
bool openRawDevice(ref NetDevice dev, const char[] name)
{
    const int fd = openRaw(name);
    if (fd < 0)
        return false;
    if (!setNonBlocking(fd))
    {
        immutable int saved = errno;
        closeFd(fd);
        errno = saved;
        return false;
    }
    dev.close();
    dev.rxFd = fd;
    dev.txFd = fd;
    dev.kind = DeviceKind.raw;
    return true;
}

/// Opens a socketpair loopback in nonblocking mode. Needs no
/// privilege and no /dev/net/tun.
bool openLoopback(ref NetDevice dev)
{
    int[2] sv = [-1, -1];
    if (socketpair(AF_UNIX, SOCK_DGRAM | NK_SOCK_CLOEXEC, 0, sv) != 0)
        return false;
    static if (NK_SOCK_CLOEXEC == 0)
    {
        fcntl(sv[0], F_SETFD, FD_CLOEXEC);
        fcntl(sv[1], F_SETFD, FD_CLOEXEC);
    }
    if (!setNonBlocking(sv[0]) || !setNonBlocking(sv[1]))
    {
        immutable int saved = errno;
        closeFd(sv[0]);
        closeFd(sv[1]);
        errno = saved;
        return false;
    }
    dev.close();
    dev.txFd = sv[0];
    dev.rxFd = sv[1];
    dev.kind = DeviceKind.loopback;
    return true;
}

unittest
{
    // A loopback frame written on txFd returns on rxFd intact.
    NetDevice dev;
    assert(dev.openLoopback());
    assert(dev.kind == DeviceKind.loopback);
    immutable ubyte[7] frame = [1, 2, 3, 4, 5, 6, 7];
    assert(writeFrame(dev.txFd, frame[]));
    ubyte[64] buf;
    const ptrdiff_t n = readFrame(dev.rxFd, buf[]);
    assert(n == 7 && buf[0 .. 7] == frame);
    // The pair is nonblocking: a second read reports no data, not an error.
    assert(readFrame(dev.rxFd, buf[]) == 0);
    dev.close();
    dev.close(); // idempotent
}

unittest
{
    // A tap name the kernel rejects leaves errno set and the device closed.
    NetDevice dev;
    assert(!dev.openTapDevice("this-name-is-far-too-long-for-ifnamsiz"));
    assert(errno == EINVAL);
    assert(dev.rxFd == -1);
}

unittest
{
    // A raw name the kernel rejects leaves errno set and the device closed.
    NetDevice dev;
    assert(!dev.openRawDevice("this-name-is-far-too-long-for-ifnamsiz"));
    assert(errno == EINVAL);
    assert(dev.rxFd == -1);
}
