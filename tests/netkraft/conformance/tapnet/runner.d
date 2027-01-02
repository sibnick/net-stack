/// Host-build TAP runner for the external wire harness (ticket
/// 729b145583). This is the long-lived binary the container starts:
/// it opens /dev/net/tun in TAP mode, wires Ipv4Stack and SocketTable
/// to the tap descriptor through the frame mediator, serves TCP echo
/// (7), UDP echo (7), and HTTP (80), and drives tickTimers from a
/// virtual clock so external tools see deterministic timer behavior.
///
/// The runner deliberately owns no test logic. Scenario rules, the
/// JSON Lines frame trace, and the virtual clock all live in the
/// mediator; the runner only glues descriptor events to it. It is
/// compiled fully static so the pinned container needs no host
/// libraries.
module netkraft.conformance.tapnet.runner;

import core.stdc.errno : errno, EINTR;
import core.stdc.stdio : printf, fflush, stdout;
import core.stdc.stdlib : exit;
import core.sys.posix.fcntl : open, O_RDONLY, O_CREAT, O_WRONLY, O_TRUNC;
import core.sys.posix.poll : poll, pollfd, POLLIN;
import core.sys.posix.time : clock_gettime, CLOCK_MONOTONIC, timespec;
import core.sys.posix.unistd : read, write, close;

/// File mode 0644 for runner artifacts (octal 644 in decimal).
private enum FILE_MODE = 420;
import netkraft.conformance.tapnet.mediator;
import netkraft.conformance.tapnet.scenario;
import netkraft.meta.config : TestLimits;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
import netkraft.net.ipv6.dispatch : Ipv6Config, Ipv6Stack;
import netkraft.net.tcp.endpoint : TcpEndpoint;
import netkraft.net.udp.endpoint : UdpEndpoint;
import netkraft.plat.host.apps;
import netkraft.plat.host.tuntap;
import netkraft.posix.socket;

@safe @nogc nothrow:

private enum POLL_TIMEOUT_MS = 5;
private enum SCENARIO_CAP = 65536;

private struct Runner
{
    Ipv4Stack stack;
    Ipv6Stack stack6;
    bool hasIpv6;
    UdpEndpoint udp;
    TcpEndpoint tcp;
    SocketTable tbl;
    Services!TestLimits svc; // table on this struct is the test profile
    Mediator med;
    ubyte[SCENARIO_CAP] scenarioBuf;
    ubyte[1518] rx;
    int tapFd = -1;
    int traceFd = -1;
    ulong startedNs;
}

/// One option kept as a C string. D's main() argument slices are NOT
/// NUL-terminated, so every path and name that crosses the C boundary
/// is copied into this owned buffer.
private struct COption
{
@safe @nogc nothrow:
    char[4096] buf;
    size_t len;

    bool set(const string v) @trusted
    {
        if (v.length == 0 || v.length >= buf.length)
            return false;
        buf[0 .. v.length] = cast(char[]) v;
        buf[v.length] = '\0';
        len = v.length;
        return true;
    }

    const(char)[] s() return @nogc nothrow pure
    {
        return buf[0 .. len];
    }

    const(char)* z() return @nogc nothrow pure
    {
        return len == 0 ? null : buf.ptr;
    }
}

/// The loop keeps `r` and the pollfd alive for every sink callback, so
/// the pointers never dangle; main is the runner's trusted boundary.
@trusted void main(string[] args)
{
    Runner r;
    COption device;
    enforce(device.set("nktap0"), "option buffer");
    ubyte[4] ip = [10, 88, 0, 2];
    ubyte[4] netmask = [255, 255, 255, 0];
    ubyte[4] gateway = [0, 0, 0, 0];
    ubyte[16] ip6 = (ubyte[16]).init;
    ubyte[16] gw6 = (ubyte[16]).init;
    ubyte prefix6 = 64;
    bool wantIpv6;
    ubyte[6] mac = [0x02, 0, 0, 0, 0, 2];
    uint speed = 1;
    int tfoBacklog = 0; // --tfo: arm TCP Fast Open on the tcp-echo/7 listener
    COption scenarioPath, tracePath, readyPath;

    for (size_t i = 1; i < args.length; i += 2)
    {
        const string opt = args[i];
        if (i + 1 >= args.length)
            die("option needs a value");
        const string val = args[i + 1];
        if (opt == "--device")
            enforce(device.set(val), "bad --device");
        else if (opt == "--ip")
            enforce(parseIpStr(val, ip), "bad --ip");
        else if (opt == "--netmask")
            enforce(parseIpStr(val, netmask), "bad --netmask");
        else if (opt == "--gw")
            enforce(parseIpStr(val, gateway), "bad --gw");
        else if (opt == "--ipv6")
        {
            enforce(parseIpv6(val, ip6), "bad --ipv6");
            wantIpv6 = true;
        }
        else if (opt == "--gw6")
            enforce(parseIpv6(val, gw6), "bad --gw6");
        else if (opt == "--prefix6")
        {
            enforce(val.length > 0 && val.length <= 3, "bad --prefix6");
            uint p = 0;
            foreach (c; val)
            {
                enforce(c >= '0' && c <= '9', "bad --prefix6");
                p = p * 10 + (c - '0');
            }
            enforce(p >= 1 && p <= 128, "bad --prefix6");
            prefix6 = cast(ubyte) p;
        }
        else if (opt == "--mac")
            enforce(parseMacStr(val, mac), "bad --mac");
        else if (opt == "--speed")
        {
            enforce(val.length > 0 && val.length <= 3, "bad --speed");
            uint v = 0;
            foreach (c; val)
            {
                enforce(c >= '0' && c <= '9', "bad --speed");
                v = v * 10 + (c - '0');
            }
            enforce(v > 0, "bad --speed");
            speed = v;
        }
        else if (opt == "--scenario")
            enforce(scenarioPath.set(val), "bad --scenario");
        else if (opt == "--trace")
            enforce(tracePath.set(val), "bad --trace");
        else if (opt == "--ready")
            enforce(readyPath.set(val), "bad --ready");
        else if (opt == "--tfo")
        {
            enforce(val.length > 0 && val.length <= 5, "bad --tfo");
            uint v = 0;
            foreach (c; val)
            {
                enforce(c >= '0' && c <= '9', "bad --tfo");
                v = v * 10 + (c - '0');
            }
            enforce(v > 0 && v <= 4096, "bad --tfo");
            tfoBacklog = cast(int) v;
        }
        else
            die("unknown option");
    }

    r.tapFd = openTap(device.s());
    if (r.tapFd < 0)
        die("cannot open TAP device (missing /dev/net/tun or CAP_NET_ADMIN?)");
    if (!setNonBlocking(r.tapFd))
        die("cannot set the TAP descriptor nonblocking");

    Scenario sc;
    if (scenarioPath.len > 0)
    {
        size_t n;
        if (!readFile(scenarioPath.z(), r.scenarioBuf[], n))
            die("cannot read scenario file");
        size_t line;
        if (!parseScenario(cast(const(char)[]) r.scenarioBuf[0 .. n], sc, line))
            die("bad scenario JSON");
    }
    if (tracePath.len > 0)
    {
        r.traceFd = createOut(tracePath.z());
        if (r.traceFd < 0)
            die("cannot create trace file");
    }
    if (!r.med.setup(r.tapFd, sc, r.traceFd))
        die("mediator setup failed");

    Ipv4Config cfg;
    cfg.localIp = ip;
    cfg.netmask = netmask;
    cfg.gateway = gateway;
    cfg.localMac = mac;
    if (!r.stack.init(cfg) || !r.tbl.link(&r.stack, &r.udp, &r.tcp))
        die("stack init failed");
    if (wantIpv6)
    {
        Ipv6Config cfg6;
        cfg6.localIp = ip6;
        cfg6.prefixLen = prefix6;
        cfg6.gateway = gw6;
        cfg6.localMac = mac;
        cfg6.skipDad = true;
        if (!r.stack6.init(cfg6, 0) || !r.tbl.linkV6(&r.stack6))
            die("ipv6 stack init failed");
        r.hasIpv6 = true;
        log("ipv6 enabled");
    }
    if (!r.svc.setup(&r.tbl))
        die("service listeners failed");
    if (tfoBacklog > 0)
    {
        // TCP Fast Open server gate (ticket 2fea09befc): arm the
        // tcp-echo/7 listener. The scapy checks drive the wire.
        if (r.tbl.setFastOpen(r.svc.tcpListenFd, tfoBacklog) != SocketError.ok)
            die("setFastOpen failed");
    }

    log3("runner up device=", device.z(), " ip=", ip);
    log1("services tcp-echo/7 udp-echo/7 http/80 ctrl/9 speed=", speed);
    if (readyPath.len > 0 && !writeReady(readyPath.z()))
        die("cannot write ready file");

    r.startedNs = monotonicNs();
    ubyte[1518] tx;
    ulong vclock;
    size_t loops;
    while (true)
    {
        pollfd pfd = {cast(int) r.tapFd, POLLIN, 0};
        const int pr = pollOnce(&pfd);
        if (pr < 0 && errno != EINTR)
            break; // tap gone: exit and let the report flush
        vclock = (monotonicNs() - r.startedNs) / 1_000_000 * speed;
        r.med.setClock(vclock);
        r.med.flushDelays();
        size_t n;
        while (r.med.nextInbound(r.rx[], n))
        {
            const size_t txLen = r.tbl.ingest(r.rx[0 .. n], vclock, tx[]);
            if (txLen > 0)
                r.med.sendOutbound(tx[0 .. txLen]);
        }
        size_t fired = 1;
        while (fired != 0)
        {
            size_t txLen;
            fired = r.tbl.tickTimers(vclock, tx[], txLen);
            if (txLen > 0)
                r.med.sendOutbound(tx[0 .. txLen]);
        }
        r.svc.step(vclock, &sinkThunk, cast(void*)&r);
        loops += 1;
        if (loops % 2000 == 0)
            stats(r);
    }
    stats(r);
    if (r.traceFd >= 0)
        close(r.traceFd);
    close(r.tapFd);
}

// -- plumbing ------------------------------------------------------------------

/// Frame sink for service emissions: everything the stack sends goes
/// through the mediator so outbound rules and the trace apply.
private void sinkThunk(const(ubyte)[] frame, void* ctx) @trusted @nogc nothrow
{
    (*cast(Runner*) ctx).med.sendOutbound(frame);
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

@trusted private ulong monotonicNs()
{
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return cast(ulong) ts.tv_sec * 1_000_000_000UL + cast(ulong) ts.tv_nsec;
}

@trusted private bool readFile(const(char)* path, ubyte[] buf, out size_t n)
{
    n = 0;
    const int fd = open(path, O_RDONLY);
    if (fd < 0)
        return false;
    while (n < buf.length)
    {
        ptrdiff_t got = read(fd, buf.ptr + n, buf.length - n);
        if (got < 0)
        {
            if (errno == EINTR)
                continue;
            close(fd);
            return false;
        }
        if (got == 0)
            break;
        n += cast(size_t) got;
    }
    close(fd);
    return n > 0;
}

@trusted private int createOut(const(char)* path)
{
    return open(path, O_CREAT | O_WRONLY | O_TRUNC, FILE_MODE);
}

@trusted private bool writeReady(const(char)* path)
{
    const int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, FILE_MODE);
    if (fd < 0)
        return false;
    const bool ok = write(fd, "ready\n".ptr, 6) == 6;
    close(fd);
    return ok;
}

private bool parseIpStr(const string s, out ubyte[4] ip) pure @nogc nothrow
{
    return parseIp(s, ip);
}

private bool parseMacStr(const string s, out ubyte[6] mac) pure @nogc nothrow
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

private int xdigit(dchar c) pure @nogc nothrow
{
    if (c >= '0' && c <= '9')
        return cast(int) c - '0';
    if (c >= 'a' && c <= 'f')
        return cast(int) c - 'a' + 10;
    return -1;
}

private void enforce(bool cond, string msg) @nogc nothrow
{
    if (!cond)
        die(msg);
}

@trusted private void die(string msg) @nogc nothrow
{
    log(msg.ptr);
    exit(1);
}

// -- logging (printf needs the C varargs boundary) -----------------------------

@trusted private void log(const char* s)
{
    printf("tapnet: %s\n", s);
    fflush(stdout);
}

@trusted private void log1(const char* s, ulong v)
{
    printf("tapnet: %s%llu\n", s, v);
    fflush(stdout);
}

@trusted private void log3(const char* a, const char* b, const char* c, ubyte[4] ip)
{
    printf("tapnet: %s%s %s%u.%u.%u.%u\n", a, b, c, ip[0], ip[1], ip[2], ip[3]);
    fflush(stdout);
}

@trusted private void stats(ref Runner r) @nogc nothrow
{
    printf("tapnet: in=%llu out=%llu drop=%llu delay=%llu dup=%llu mut=%llu cor=%llu\n",
            r.med.inFrames, r.med.outFrames, r.med.dropped, r.med.delayed,
            r.med.duplicated, r.med.mutated, r.med.corrupted);
    fflush(stdout);
}
