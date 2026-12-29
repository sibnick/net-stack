/// NetKraft host sample server: the stack running on Linux with no
/// Unikraft, no QEMU, and no container (ticket 890759119f).
///
/// Run it with a TAP interface to talk to real peers:
///
///   sudo ip tuntap add dev nktap0 mode tap user $USER
///   sudo ip addr add 10.88.0.1/24 dev nktap0 && sudo ip link set nktap0 up
///   build/netkraft_host --tap nktap0 --ip 10.88.0.2
///   nc 10.88.0.2 7          # TCP echo
///   curl http://10.88.0.2/  # fixed HTTP responder
///
/// Run it on a live interface (in-guest transport, ticket 940513cdd2):
///
///   build/netkraft_host --dev eth0 --ip 10.0.2.15 --gw 10.0.2.2
///
/// --dev claims the interface with an AF_PACKET socket; the kernel IP
/// stack on it must be unused. The interface MAC is read from the
/// device unless --mac overrides it.
///
/// Without --tap or --dev it opens a private loopback pair: no
/// privilege, no external peer, useful as a liveness check of this
/// binary.
///
/// The app drives HostRuntime (device pump) plus the plat/host app
/// suite (TCP/UDP echo 7, HTTP 80, control 9) with the real
/// monotonic clock, mirroring how tests drive a virtual clock.
module netkraft.sample.host;

import core.stdc.errno : errno, EINTR;
import core.stdc.stdio : printf, fflush, stdout;
import core.stdc.stdlib : exit;
import core.sys.posix.poll : poll, pollfd, POLLIN;

import netkraft.meta.config : AppLimits;
import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.sample.micro_httpd;
import netkraft.plat.host.apps;
import netkraft.plat.host.device;
import netkraft.plat.host.runtime;
import netkraft.plat.host.time;
import netkraft.plat.host.tuntap : hwAddress;
import netkraft.proto.types : TcpState;
import netkraft.posix.socket;

@safe @nogc nothrow:

private enum POLL_TIMEOUT_MS = 5;
private enum STATS_INTERVAL_MS = 1000;

/// Everything the sample owns, kept alive for every sink callback so
/// the pointers passed through the C boundary never dangle. Static:
/// with the serve limits profile the socket table is tens of MB and
/// must not live on main()'s stack.
private struct Sample
{
    HostRuntime rt;
    Services!AppLimits svc;
    MicroServer!AppLimits micro;
}

__gshared Sample g_sample;

@trusted void main(string[] args)
{
    ref Sample s = g_sample; // static storage: too large for the stack
    bool useTap;
    bool useRaw;
    char[16] devName;
    size_t devLen;
    ubyte[4] ip = [10, 88, 0, 2];
    ubyte[4] netmask = [255, 255, 255, 0];
    ubyte[4] gateway = [0, 0, 0, 0];
    ubyte[6] mac = [0x02, 0, 0, 0, 0, 2];
    bool macGiven;
    bool showStats;

    for (size_t i = 1; i < args.length; ++i)
    {
        const string opt = args[i];
        if (opt == "--help")
        {
            usage();
            return;
        }
        if (opt == "--stats")
        {
            showStats = true;
            continue;
        }
        if (i + 1 >= args.length)
            die("option needs a value");
        const string val = args[i + 1];
        if (opt == "--tap")
        {
            enforce(val.length > 0 && val.length <= 15, "bad --tap name");
            devName[0 .. val.length] = cast(char[]) val;
            devLen = val.length;
            useTap = true;
            i += 1;
        }
        else if (opt == "--dev")
        {
            enforce(val.length > 0 && val.length <= 15, "bad --dev name");
            devName[0 .. val.length] = cast(char[]) val;
            devLen = val.length;
            useRaw = true;
            i += 1;
        }
        else if (opt == "--ip")
        {
            enforce(parseIpStr(val, ip), "bad --ip");
            i += 1;
        }
        else if (opt == "--netmask")
        {
            enforce(parseIpStr(val, netmask), "bad --netmask");
            i += 1;
        }
        else if (opt == "--gw")
        {
            enforce(parseIpStr(val, gateway), "bad --gw");
            i += 1;
        }
        else if (opt == "--mac")
        {
            enforce(parseMacStr(val, mac), "bad --mac");
            macGiven = true;
            i += 1;
        }
        else
            die("unknown option");
    }
    enforce(!(useTap && useRaw), "--tap and --dev are exclusive");

    NetDevice dev;
    if (useTap)
    {
        if (!dev.openTapDevice(devName[0 .. devLen]))
            die("cannot open TAP device (missing /dev/net/tun or CAP_NET_ADMIN?)");
    }
    else if (useRaw)
    {
        if (!macGiven && !hwAddress(devName[0 .. devLen], mac))
            die("cannot read interface MAC (bad --dev name or no CAP_NET_ADMIN?)");
        if (!dev.openRawDevice(devName[0 .. devLen]))
            die("cannot open raw device (no CAP_NET_RAW or interface is down?)");
    }
    else if (!dev.openLoopback())
        die("cannot open loopback socketpair");

    Ipv4Config cfg;
    cfg.localIp = ip;
    cfg.netmask = netmask;
    cfg.gateway = gateway;
    cfg.localMac = mac;
    if (!s.rt.init(cfg, dev))
        die("stack init failed");
    if (!s.svc.setup(&s.rt.tbl))
        die("service listeners failed");
    if (!s.micro.setup(&s.rt.tbl))
        die("micro listener failed");

    log("up");
    if (useTap || useRaw)
        logDev(devName[0 .. devLen], ip);
    else
        log("device=loopback (private pair, no external peer)");
    log("services tcp-echo/7 udp-echo/7 http/80 ctrl/9 micro/3000");

    s.run(showStats);
    s.rt.close();
}

private:

/// The pump loop: poll the device, read the clock once, run one pump
/// round, then advance the services. Identical order to the tapnet
/// runner, minus the mediator. The pollfd pointer crosses into C for
/// the duration of one poll; run owns the frame.
@trusted void run(ref Sample s, bool showStats)
{
    const ulong started = monotonicNs();
    ulong lastStats;
    while (true)
    {
        pollfd pfd = {cast(int) s.rt.dev.rxFd, POLLIN, 0};
        const int pr = pollOnce(&pfd);
        if (pr < 0 && errno != EINTR)
            break; // device gone: exit cleanly
        const ulong nowMs = (monotonicNs() - started) / 1_000_000UL;
        s.rt.step(nowMs, &deviceSink, &s.rt.dev);
        s.svc.step(nowMs, &deviceSink, &s.rt.dev);
        s.micro.step(nowMs, &deviceSink, &s.rt.dev);
        if (showStats && nowMs - lastStats >= STATS_INTERVAL_MS)
        {
            lastStats = nowMs;
            statsLine(s, nowMs);
        }
    }
}

/// Per-second resource census: TCP slots per state in the socket
/// table, the 2MSL table occupancy, and the micro listener backlog
/// plus connection counters. Diagnoses accept-path wedges without a
/// debugger: which table filled, and whether the listener starves or
/// the app stopped draining it. [Ticket 4cc35e1a32]
@trusted void statsLine(ref Sample s, ulong nowMs)
{
    size_t[TcpState.max + 1] n;
    auto tbl = &s.rt.tbl;
    for (int fd = tbl.descriptorBase(); fd < tbl.descriptorEnd(); ++fd)
    {
        TcpState st;
        if (tbl.stateOf(fd, st))
            n[cast(size_t) st] += 1;
    }
    size_t noStack, closed, pendStuck, rxWait;
    s.micro.diag(noStack, closed, pendStuck, rxWait);
    printf("stats t=%zu listen=%zu synRecv=%zu est=%zu closeWait=%zu finWait1=%zu"
            ~ " finWait2=%zu lastAck=%zu closing=%zu usedClosed=%zu tw=%zu/%d | micro live=%zu"
            ~ " acc=%zu cls=%zu nst=%zu clo=%zu pnd=%zu rxw=%zu dat=%zu eof=%zu"
            ~ " err=%zu tmo=%zu rst=%zu wai=%zu backlog=%zu\n",
            cast(size_t) nowMs, n[cast(size_t) TcpState.LISTEN],
            n[cast(size_t) TcpState.SYN_RECEIVED], n[cast(size_t) TcpState.ESTABLISHED],
            n[cast(size_t) TcpState.CLOSE_WAIT], n[cast(size_t) TcpState.FIN_WAIT_1],
            n[cast(size_t) TcpState.FIN_WAIT_2], n[cast(size_t) TcpState.LAST_ACK],
            n[cast(size_t) TcpState.CLOSING], n[cast(size_t) TcpState.CLOSED],
            tbl.timeWaitCount(), cast(int) tbl.MAX_TIME_WAIT, s.micro.live(),
            s.micro.statAccepts, s.micro.statCloses, noStack, closed,
            pendStuck, rxWait, s.micro.statData, s.micro.statEof,
            s.micro.statErrClosed, s.micro.statTimeout, s.micro.statReset,
            s.micro.statWait, tbl.backlogOf(s.micro.listenFd));
    printf("codes");
    foreach (k; 1 .. 11)
        printf(" %zu", s.micro.statRecvCodes[k]);
    printf("\n");
    fflush(stdout);
}

@trusted private int pollOnce(scope pollfd* pfd)
{
    while (true)
    {
        const int pr = poll(pfd, 1, POLL_TIMEOUT_MS);
        if (pr >= 0 || errno != EINTR)
            return pr;
    }
}

bool parseIpStr(const string s, out ubyte[4] ip) pure @nogc nothrow
{
    size_t i;
    foreach (o; 0 .. 4)
    {
        uint v = 0;
        size_t digits;
        while (i < s.length && s[i] >= '0' && s[i] <= '9')
        {
            v = v * 10 + (s[i] - '0');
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

bool parseMacStr(const string s, out ubyte[6] mac) pure @nogc nothrow
{
    if (s.length != 17)
        return false;
    foreach (k; 0 .. 6)
    {
        const int hi = xdigit(s[3 * k]), lo = xdigit(s[3 * k + 1]);
        if (hi < 0 || lo < 0 || (k < 5 && s[3 * k + 2] != ':'))
            return false;
        mac[k] = cast(ubyte)((hi << 4) | lo);
    }
    return true;
}

int xdigit(dchar c) pure @nogc nothrow
{
    if (c >= '0' && c <= '9')
        return cast(int) c - '0';
    if (c >= 'a' && c <= 'f')
        return cast(int) c - 'a' + 10;
    return -1;
}

void usage()
{
    log("usage: netkraft_host [--tap <name> | --dev <ifname>] [--ip a.b.c.d]");
    log("                     [--netmask a.b.c.d] [--gw a.b.c.d]");
    log("                     [--mac xx:xx:xx:xx:xx:xx] [--stats]");
}

void enforce(bool cond, string msg) @nogc nothrow
{
    if (!cond)
        die(msg);
}

@trusted void die(string msg) @nogc nothrow
{
    log(msg.ptr);
    exit(1);
}

// -- logging (printf needs the C varargs boundary) -----------------------------

@trusted void log(const char* s)
{
    printf("netkraft-host: %s\n", s);
    fflush(stdout);
}

@trusted void logDev(const char[] name, const ref ubyte[4] ip)
{
    printf("netkraft-host: device=%.*s ip=%u.%u.%u.%u\n", cast(int) name.length,
            name.ptr, ip[0], ip[1], ip[2], ip[3]);
    fflush(stdout);
}
