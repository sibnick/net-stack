/// Hermetic Linux netns + veth regression test for the raw (--dev)
/// datapath [Ticket 5e6d6ed0e7].
///
/// Runs HostRuntime plus the plat/host echo services on --if, then a
/// client thread connects through the kernel on the veth peer. The
/// test changes no ethtool feature, so every inbound TCP and UDP frame
/// carries the deferred transport checksum that a fresh veth produces.
/// Before ticket 5e6d6ed0e7 the stack dropped all of them and only ARP
/// and ICMP worked on --dev. PASS needs a TCP handshake, TCP echo, and
/// UDP echo to complete.
module netkraft.raw_dev_veth;

import core.atomic : MemoryOrder, atomicLoad, atomicStore;
import core.stdc.errno : errno, EINPROGRESS;
import core.stdc.stdio : fflush, printf, stdout;
import core.stdc.stdlib : exit;
import core.stdc.string : memcmp, memset;
import core.sys.posix.unistd : close;
import core.sys.posix.fcntl : F_SETFL, F_GETFL, O_NONBLOCK, fcntl;
import core.sys.posix.poll : poll, pollfd, POLLIN, POLLOUT;
import core.sys.posix.pthread : pthread_create, pthread_join, pthread_t;
import core.sys.posix.sys.socket : AF_INET, getsockopt, socket, SOCK_DGRAM, SOCK_STREAM;
import netkraft.meta.config : AppLimits;
import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.plat.host.apps : Services;
import netkraft.plat.host.device : NetDevice, openRawDevice;
import netkraft.plat.host.runtime : HostRuntime, deviceSink;
import netkraft.plat.host.time : monotonicNs;
import netkraft.plat.host.tuntap : hwAddress;

@trusted:

private enum ushort ECHO_PORT = 7;
private enum uint SERVER_IN_ADDR = 0x02005B0A; // 10.91.0.2 bytes in memory order
private enum size_t DEADLINE_MS = 20_000;
private enum int SOL_SOCKET = 1;
private enum int SO_ERROR = 4;

// Result flags written by the client thread, read by the pump loop.
// 1 = echo verified, 2 = failed.
private __gshared int tcpDone;
private __gshared int udpDone;

// Minimal struct sockaddr_in.
private struct SockAddrIn
{
    ushort sin_family;
    ushort sin_port_be;
    uint sin_addr_be;
    ubyte[8] sin_zero;
}

private extern (C)
{
    int connect(int fd, const(void)* addr, uint len);
    ptrdiff_t send(int fd, const(void)* buf, size_t len, int flags);
    ptrdiff_t recv(int fd, void* buf, size_t len, int flags);
    ptrdiff_t sendto(int fd, const(void)* buf, size_t len, int flags,
            const(void)* addr, uint addrlen);
    ptrdiff_t recvfrom(int fd, void* buf, size_t len, int flags, void* addr, uint* addrlen);
}

private SockAddrIn serverAddr(ushort port)
{
    SockAddrIn a;
    memset(&a, 0, SockAddrIn.sizeof);
    a.sin_family = AF_INET;
    a.sin_port_be = cast(ushort)((port >> 8) | (port << 8));
    a.sin_addr_be = SERVER_IN_ADDR;
    return a;
}

/// Nonblocking connect with a 250 ms window. ARP round-trips and SYN
/// retransmits make the first attempt fail; the caller retries.
private bool tryConnect(int fd, const SockAddrIn* addr)
{
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    if (connect(fd, cast(const(void)*) addr, cast(uint) SockAddrIn.sizeof) == 0)
        return true;
    if (errno != EINPROGRESS)
        return false;
    pollfd pfd = {fd, POLLOUT, 0};
    if (poll(&pfd, 1, 250) <= 0)
        return false;
    int err = 0;
    uint len = int.sizeof;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0)
        return false;
    return err == 0;
}

private alias ShInt = shared int;

private ShInt* flagPtr(int* p) @trusted
{
    return cast(ShInt*) p;
}

/// Client thread: TCP echo, then UDP echo, against the stack. Each
/// leg has a 12 s window, inside the pump deadline.
extern (C) void* clientMain(void*)
{
    enum ubyte[5] payload = [cast(ubyte) 'P', 'I', 'N', 'G', cast(ubyte) '\n'];
    immutable ulong started = monotonicNs();

    bool tcpOk = false;
    ubyte[5] got = 0;
    while (!tcpOk && (monotonicNs() - started) / 1_000_000UL < 12_000)
    {
        const int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0)
            break;
        SockAddrIn addr = serverAddr(ECHO_PORT);
        if (tryConnect(fd, &addr) && send(fd, payload.ptr, payload.length,
                0) == cast(ptrdiff_t) payload.length)
        {
            pollfd pfd = {fd, POLLIN, 0};
            if (poll(&pfd, 1, 1_000) > 0 && recv(fd, got.ptr, got.length,
                    0) == 5 && memcmp(payload.ptr, got.ptr, 5) == 0)
                tcpOk = true;
        }
        close(fd);
    }
    atomicStore!(MemoryOrder.seq)(*flagPtr(&tcpDone), tcpOk ? 1 : 2);

    bool udpOk = false;
    const int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ufd >= 0)
    {
        SockAddrIn addr = serverAddr(ECHO_PORT);
        while (!udpOk && (monotonicNs() - started) / 1_000_000UL < 12_000)
        {
            sendto(ufd, payload.ptr, payload.length, 0, &addr, cast(uint) SockAddrIn.sizeof);
            pollfd pfd = {ufd, POLLIN, 0};
            if (poll(&pfd, 1, 250) > 0)
            {
                ubyte[64] rx;
                SockAddrIn from;
                uint flen = cast(uint) SockAddrIn.sizeof;
                const ptrdiff_t n = recvfrom(ufd, rx.ptr, rx.length, 0, &from, &flen);
                if (n == cast(ptrdiff_t) payload.length && memcmp(payload.ptr, rx.ptr, 5) == 0)
                    udpOk = true;
            }
        }
        close(ufd);
    }
    atomicStore!(MemoryOrder.seq)(*flagPtr(&udpDone), udpOk ? 1 : 2);
    return null;
}

@trusted void main(string[] args)
{
    string devName;
    for (size_t i = 1; i + 1 < args.length; i += 2)
        if (args[i] == "--if")
            devName = args[i + 1];
    if (devName.length == 0)
    {
        printf("usage: netkraft_raw_dev_veth --if <veth0>\n");
        fflush(stdout);
        exit(2);
    }

    ubyte[6] mac;
    if (!hwAddress(devName, mac))
    {
        printf("raw_dev_veth: cannot read MAC of %.*s\n", cast(int) devName.length, devName.ptr);
        fflush(stdout);
        exit(2);
    }
    NetDevice dev;
    if (!dev.openRawDevice(devName))
    {
        printf("raw_dev_veth: cannot open raw device %.*s\n", cast(int) devName.length, devName.ptr);
        fflush(stdout);
        exit(2);
    }

    static HostRuntime rt; // serve-profile table is tens of MB: not stack
    static Services!AppLimits svc;
    Ipv4Config cfg;
    cfg.localIp = [10, 91, 0, 2];
    cfg.netmask = [255, 255, 255, 0];
    cfg.gateway = [10, 91, 0, 1];
    cfg.localMac = mac;
    if (!rt.init(cfg, dev))
    {
        printf("raw_dev_veth: stack init failed\n");
        fflush(stdout);
        exit(2);
    }
    if (!svc.setup(&rt.tbl))
    {
        printf("raw_dev_veth: service setup failed\n");
        fflush(stdout);
        exit(2);
    }

    pthread_t th;
    if (pthread_create(&th, null, &clientMain, null) != 0)
    {
        printf("raw_dev_veth: cannot start client thread\n");
        fflush(stdout);
        exit(2);
    }

    // Pump device and services until both legs finish or the deadline.
    const ulong started = monotonicNs();
    bool pass = false;
    while ((monotonicNs() - started) / 1_000_000UL < DEADLINE_MS)
    {
        pollfd pfd = {cast(int) rt.dev.rxFd, POLLIN, 0};
        poll(&pfd, 1, 10);
        immutable ulong nowMs = (monotonicNs() - started) / 1_000_000UL;
        rt.step(nowMs, &deviceSink, &rt.dev);
        svc.step(nowMs, &deviceSink, &rt.dev);
        immutable int tcp = atomicLoad!(MemoryOrder.acq)(*flagPtr(&tcpDone));
        immutable int udp = atomicLoad!(MemoryOrder.acq)(*flagPtr(&udpDone));
        if (tcp == 1 && udp == 1)
        {
            pass = true;
            break;
        }
        if (tcp == 2 || udp == 2)
            break; // a leg failed for its own reason
    }
    pthread_join(th, null); // the client has a shorter window: it ends first

    const int tcpFinal = atomicLoad!(MemoryOrder.acq)(*flagPtr(&tcpDone));
    const int udpFinal = atomicLoad!(MemoryOrder.acq)(*flagPtr(&udpDone));
    fflush(stdout);
    if (pass)
        printf("raw_dev_veth: PASS\n");
    else
        printf("raw_dev_veth: FAIL (tcp=%d udp=%d)\n", tcpFinal, udpFinal);
    fflush(stdout);
    exit(pass ? 0 : 1);
}
