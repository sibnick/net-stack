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
/// --config names one flat JSON file (ticket 014f621ccc). It carries
/// the same knobs as the flags: backend, dev, ip, mask, gw, mac,
/// queues, spin_us, ring_kb, mtu, cc, ports, bpf_obj, stats_path,
/// and pcap. A flag beats the file for each key. The reader is
/// strict: a malformed file stops the sample with one error line.
///
/// The app drives HostRuntime (device pump) plus the plat/host app
/// suite (TCP/UDP echo 7, HTTP 80, control 9) with the real
/// monotonic clock, mirroring how tests drive a virtual clock.
module netkraft.sample.host;

import core.atomic : MemoryOrder, atomicLoad, atomicStore;
import core.stdc.errno : errno, EINTR;
import core.stdc.signal : SIGINT, SIGTERM, signal;
import core.stdc.stdio : printf, fflush, stdout;
import core.stdc.stdlib : calloc, exit, free;
import core.sys.posix.stdlib : setenv;
import core.sys.posix.poll : poll, pollfd, POLLIN;
import core.sys.posix.pthread : pthread_create, pthread_join, pthread_t;

import netkraft.ffm.abi : FfmAbiTable, ipv4ToBe;
import netkraft.meta.config : AppLimits;
import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.sample.micro_httpd;
import netkraft.plat.host.apps;
import netkraft.plat.host.config_file : JsonConfig, loadJsonConfigFile;
import netkraft.plat.host.device;
import netkraft.plat.host.runtime;
import netkraft.plat.host.shard_runtime : HOST_MAX_SHARDS, NK_HOST_BACKEND_AF_XDP,
    NetkraftHostConfig, netkraft_host_init, netkraft_host_shutdown;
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
    bool useXdp;
    char[16] devName;
    size_t devLen;
    char[256] bpfPath;
    size_t bpfLen;
    char[256] statsPath;
    size_t statsLen;
    char[256] pcapPath;
    size_t pcapLen;
    char[256] configPath;
    size_t configLen;
    bool queuesGiven;
    bool spinGiven;
    bool ringGiven;
    ubyte[4] ip = [10, 88, 0, 2];
    ubyte[4] netmask = [255, 255, 255, 0];
    ubyte[4] gateway = [0, 0, 0, 0];
    ubyte[6] mac = [0x02, 0, 0, 0, 0, 2];
    bool ipGiven;
    bool maskGiven;
    bool gwGiven;
    bool macGiven;
    bool showStats;
    ushort queues = 1;
    uint spinUs = 50;
    uint ringKb = 64;
    uint mtuOverride = 0;
    char[16] ccName;
    size_t ccLen;
    ushort[64] xdpPorts;
    uint xdpPortCount;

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
        else if (opt == "--xdp")
        {
            enforce(val.length > 0 && val.length <= 15, "bad --xdp name");
            devName[0 .. val.length] = cast(char[]) val;
            devLen = val.length;
            useXdp = true;
            i += 1;
        }
        else if (opt == "--config")
        {
            enforce(configLen == 0 && val.length > 0
                    && val.length < configPath.length, "bad --config path");
            configPath[0 .. val.length] = cast(char[]) val;
            configLen = val.length;
            i += 1;
        }
        else if (opt == "--queues")
        {
            uint qv;
            enforce(parseUintStr(val, qv) && qv >= 1 && qv <= HOST_MAX_SHARDS, "bad --queues");
            queues = cast(ushort) qv;
            queuesGiven = true;
            i += 1;
        }
        else if (opt == "--spin-us")
        {
            enforce(parseUintStr(val, spinUs), "bad --spin-us");
            spinGiven = true;
            i += 1;
        }
        else if (opt == "--ring-kb")
        {
            enforce(parseUintStr(val, ringKb) && ringKb >= 4 && ringKb <= 4096
                    && (ringKb & (ringKb - 1)) == 0, "bad --ring-kb");
            ringGiven = true;
            i += 1;
        }
        else if (opt == "--mtu")
        {
            enforce(parseUintStr(val, mtuOverride) && mtuOverride >= 576
                    && mtuOverride <= 9000, "bad --mtu");
            i += 1;
        }
        else if (opt == "--cc")
        {
            enforce(val == "reno" || val == "newreno" || val == "cubic"
                    || val == "bbr", "bad --cc (expected reno|cubic|bbr)");
            ccName[0 .. val.length] = cast(char[]) val;
            ccLen = val.length;
            i += 1;
        }
        else if (opt == "--ports")
        {
            enforce(parsePortsStr(val, xdpPorts[], xdpPortCount), "bad --ports");
            i += 1;
        }
        else if (opt == "--bpf")
        {
            enforce(val.length > 0 && val.length < bpfPath.length, "bad --bpf path");
            bpfPath[0 .. val.length] = cast(char[]) val;
            bpfLen = val.length;
            i += 1;
        }
        else if (opt == "--stats-file")
        {
            enforce(val.length > 0 && val.length < statsPath.length, "bad --stats-file path");
            statsPath[0 .. val.length] = cast(char[]) val;
            statsLen = val.length;
            i += 1;
        }
        else if (opt == "--pcap")
        {
            enforce(val.length > 0 && val.length < pcapPath.length, "bad --pcap path");
            pcapPath[0 .. val.length] = cast(char[]) val;
            pcapLen = val.length;
            i += 1;
        }
        else if (opt == "--ip")
        {
            enforce(parseIpStr(val, ip), "bad --ip");
            ipGiven = true;
            i += 1;
        }
        else if (opt == "--netmask")
        {
            enforce(parseIpStr(val, netmask), "bad --netmask");
            maskGiven = true;
            i += 1;
        }
        else if (opt == "--gw")
        {
            enforce(parseIpStr(val, gateway), "bad --gw");
            gwGiven = true;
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

    // File values fill every field that a flag did not set (ticket
    // 014f621ccc). A flag wins over the file for each key.
    JsonConfig fileCfg;
    if (configLen > 0)
    {
        configPath[configLen] = '\0';
        enforce(loadJsonConfigFile(configPath[0 .. configLen], fileCfg), "bad --config file");
        if (fileCfg.hasBackend && !useTap && !useRaw && !useXdp)
        {
            const(char)[] fb = fileCfg.backend[0 .. fileCfg.backendLen];
            if (fb == "tap")
                useTap = true;
            else if (fb == "raw")
                useRaw = true;
            else if (fb == "xdp" || fb == "af_xdp")
                useXdp = true;
            else
                enforce(fb == "loopback", "bad config backend");
        }
        if (devLen == 0 && fileCfg.hasDev && fileCfg.devLen > 0)
        {
            enforce(fileCfg.devLen <= 15, "bad config dev");
            devName[0 .. fileCfg.devLen] = fileCfg.dev[0 .. fileCfg.devLen];
            devLen = fileCfg.devLen;
        }
        if (!ipGiven && fileCfg.hasIp)
        {
            enforce(parseIpStr(fileCfg.ip[0 .. fileCfg.ipLen], ip), "bad config ip");
            ipGiven = true;
        }
        if (!maskGiven && fileCfg.hasMask)
        {
            enforce(parseIpStr(fileCfg.mask[0 .. fileCfg.maskLen], netmask), "bad config mask");
            maskGiven = true;
        }
        if (!gwGiven && fileCfg.hasGw)
        {
            enforce(parseIpStr(fileCfg.gw[0 .. fileCfg.gwLen], gateway), "bad config gw");
            gwGiven = true;
        }
        if (!macGiven && fileCfg.hasMac)
        {
            enforce(parseMacStr(fileCfg.mac[0 .. fileCfg.macLen], mac), "bad config mac");
            macGiven = true;
        }
        if (!queuesGiven && fileCfg.hasQueues)
        {
            enforce(fileCfg.queues >= 1 && fileCfg.queues <= HOST_MAX_SHARDS, "bad config queues");
            queues = cast(ushort) fileCfg.queues;
        }
        if (!spinGiven && fileCfg.hasSpinUs)
            spinUs = fileCfg.spinUs;
        if (!ringGiven && fileCfg.hasRingKb)
        {
            enforce(fileCfg.ringKb >= 4 && fileCfg.ringKb <= 4096
                    && (fileCfg.ringKb & (fileCfg.ringKb - 1)) == 0, "bad config ring_kb");
            ringKb = fileCfg.ringKb;
        }
        if (mtuOverride == 0 && fileCfg.hasMtu)
        {
            enforce(fileCfg.mtu >= 576 && fileCfg.mtu <= 9000, "bad config mtu");
            mtuOverride = fileCfg.mtu;
        }
        if (ccLen == 0 && fileCfg.hasCc)
        {
            const(char)[] fc = fileCfg.cc[0 .. fileCfg.ccLen];
            enforce(fc == "reno" || fc == "newreno" || fc == "cubic" || fc == "bbr",
                    "bad config cc (expected reno|cubic|bbr)");
            enforce(fileCfg.ccLen < ccName.length, "bad config cc");
            ccName[0 .. fileCfg.ccLen] = fileCfg.cc[0 .. fileCfg.ccLen];
            ccLen = fileCfg.ccLen;
        }
        if (xdpPortCount == 0 && fileCfg.hasPorts)
        {
            xdpPorts[] = fileCfg.ports;
            xdpPortCount = fileCfg.portCount;
        }
        if (bpfLen == 0 && fileCfg.hasBpfObj && fileCfg.bpfLen > 0)
        {
            enforce(fileCfg.bpfLen < bpfPath.length, "bad config bpf_obj");
            bpfPath[0 .. fileCfg.bpfLen] = fileCfg.bpfObj[0 .. fileCfg.bpfLen];
            bpfLen = fileCfg.bpfLen;
        }
        if (statsLen == 0 && fileCfg.hasStatsPath && fileCfg.statsPathLen > 0)
        {
            enforce(fileCfg.statsPathLen < statsPath.length, "bad config stats_path");
            statsPath[0 .. fileCfg.statsPathLen] = fileCfg.statsPath[0 .. fileCfg.statsPathLen];
            statsLen = fileCfg.statsPathLen;
        }
        if (pcapLen == 0 && fileCfg.hasPcap && fileCfg.pcapLen > 0)
        {
            enforce(fileCfg.pcapLen < pcapPath.length, "bad config pcap");
            pcapPath[0 .. fileCfg.pcapLen] = fileCfg.pcap[0 .. fileCfg.pcapLen];
            pcapLen = fileCfg.pcapLen;
        }
    }
    enforce((useTap ? 1 : 0) + (useRaw ? 1 : 0) + (useXdp ? 1 : 0) <= 1,
            "--tap, --dev, and --xdp are exclusive");

    if (useXdp)
    {
        if (xdpPortCount == 0)
        {
            xdpPorts[0] = MICRO_PORT;
            xdpPortCount = 1;
        }
        if (bpfLen > 0)
        {
            bpfPath[bpfLen] = '\0';
            setenv("NETKRAFT_BPF_OBJ", bpfPath.ptr, 1);
        }
        if (statsLen > 0)
        {
            statsPath[statsLen] = '\0';
            setenv("NETKRAFT_STATS_PATH", statsPath.ptr, 1);
        }
        if (pcapLen > 0)
        {
            pcapPath[pcapLen] = '\0';
            setenv("NETKRAFT_PCAP", pcapPath.ptr, 1);
        }
        if (mtuOverride > 0)
        {
            char[16] mtuBuf;
            immutable size_t mlen = writeUintStr(mtuBuf[], mtuOverride);
            mtuBuf[mlen] = '\0';
            setenv("NETKRAFT_MTU", mtuBuf.ptr, 1);
        }
        if (ccLen > 0)
        {
            ccName[ccLen] = '\0';
            setenv("NETKRAFT_CC", ccName.ptr, 1);
        }
        devName[devLen] = '\0';
        NetkraftHostConfig hcfg;
        hcfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
        hcfg.backend = NK_HOST_BACKEND_AF_XDP;
        hcfg.dev_name = devName.ptr;
        hcfg.ip_be = ipGiven ? ipv4ToBe(ip) : 0;
        hcfg.netmask_be = maskGiven ? ipv4ToBe(netmask) : 0;
        hcfg.gw_be = gwGiven ? ipv4ToBe(gateway) : 0;
        if (macGiven)
        {
            hcfg.mac = mac;
            hcfg.has_mac = 1;
        }
        hcfg.queues = queues;
        hcfg.spin_us = spinUs;
        hcfg.ports = xdpPorts.ptr;
        hcfg.port_count = xdpPortCount;
        hcfg.ring_bytes = ringKb * 1024u;
        runXdpServer(&hcfg, devName[0 .. devLen]);
        return;
    }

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

bool parseIpStr(const(char)[] s, out ubyte[4] ip) pure @nogc nothrow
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

bool parseMacStr(const(char)[] s, out ubyte[6] mac) pure @nogc nothrow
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
    log("usage: netkraft_host [--tap <name> | --dev <ifname> | --xdp <ifname>]");
    log("                     [--config <json-file>]");
    log("                     [--queues N] [--ports p1,p2] [--spin-us us] [--ring-kb kb] [--mtu bytes] [--cc reno|cubic|bbr] [--bpf path] [--stats-file path] [--pcap path]");
    log("                     [--ip a.b.c.d] [--netmask a.b.c.d] [--gw a.b.c.d]");
    log("                     [--mac xx:xx:xx:xx:xx:xx] [--stats]");
}

private size_t writeUintStr(char[] dst, uint v) pure @nogc nothrow
{
    char[12] rev;
    size_t n = 0;
    if (v == 0)
        rev[n++] = '0';
    else
    {
        while (v != 0)
        {
            rev[n++] = cast(char)('0' + (v % 10));
            v /= 10;
        }
    }
    foreach (j; 0 .. n)
        dst[j] = rev[n - 1 - j];
    return n;
}

private bool parseUintStr(const(char)[] s, out uint val) pure @nogc nothrow
{
    val = 0;
    if (s.length == 0)
        return false;
    foreach (c; s)
    {
        if (c < '0' || c > '9')
            return false;
        immutable uint d = cast(uint)(c - '0');
        if (val > (uint.max - d) / 10)
            return false;
        val = val * 10 + d;
    }
    return true;
}

private bool parsePortsStr(const(char)[] s, ushort[] outPorts, out uint count) pure @nogc nothrow
{
    count = 0;
    size_t i = 0;
    while (i < s.length)
    {
        while (i < s.length && (s[i] == ',' || s[i] == ' '))
            i += 1;
        if (i >= s.length)
            break;
        size_t start = i;
        while (i < s.length && s[i] != ',' && s[i] != ' ')
            i += 1;
        uint p;
        if (!parseUintStr(s[start .. i], p) || p == 0 || p > 65535 || count >= outPorts.length)
            return false;
        outPorts[count] = cast(ushort) p;
        count += 1;
    }
    return count > 0;
}

// ---------------------------------------------------------------------------
// Multi-shard AF_XDP FFM v4 worker loop
// ---------------------------------------------------------------------------

private enum size_t XDP_RX_CAP = 4096;
private enum size_t XDP_REPLY_CAP = 256;

private shared uint g_xdpStop;

private extern (C) @trusted @nogc nothrow void xdpSignalHandler(int)
{
    atomicStore!(MemoryOrder.rel)(g_xdpStop, 1u);
}

private enum size_t XDP_BLOB_MAX_BYTES = 1024 * 1024;
private __gshared ubyte[XDP_BLOB_MAX_BYTES] g_xdpBlob;
private __gshared bool g_xdpBlobReady;

private void ensureXdpBlob() @trusted @nogc nothrow
{
    if (g_xdpBlobReady)
        return;
    foreach (i; 0 .. g_xdpBlob.length)
        g_xdpBlob[i] = cast(ubyte)('A' + (i % 26));
    g_xdpBlobReady = true;
}

private struct XdpHttpConn
{
    int fd = -1;
    ubyte[XDP_RX_CAP] rx;
    size_t rxLen;
    ubyte[XDP_REPLY_CAP] reply;
    const(ubyte)[] pend;
    size_t pendOff;
    const(ubyte)[] pendBody;
    size_t pendBodyOff;
    bool closeAfter;
}

private struct XdpWorkerCtx
{
    const(FfmAbiTable)* abi;
    int shard;
    int fdBase;
    int listenFd;
    int connCap;
    XdpHttpConn* conns;
}

@trusted private void runXdpServer(const(NetkraftHostConfig)* hcfg, const char[] devName)
{
    const(FfmAbiTable)* abi = netkraft_host_init(hcfg);
    if (abi is null)
        die("netkraft_host_init (AF_XDP) failed");
    scope (exit)
        netkraft_host_shutdown();

    atomicStore!(MemoryOrder.rel)(g_xdpStop, 0u);
    signal(SIGINT, &xdpSignalHandler);
    signal(SIGTERM, &xdpSignalHandler);

    immutable int lfd = abi.socketTcp();
    if (lfd < 0 || abi.bind(lfd, 0, MICRO_PORT) != 0 || abi.listen(lfd, 4096) != 0)
        die("AF_XDP listener setup failed");

    immutable int sc = abi.shardCount();
    immutable int stride = abi.fdStride();
    log("up");
    printf("netkraft-host: backend=af_xdp device=%.*s shards=%d stride=%d ring_kb=%u port=%u\n",
            cast(int) devName.length, devName.ptr, sc, stride,
            hcfg.ring_bytes / 1024u, cast(uint) MICRO_PORT);
    fflush(stdout);

    pthread_t[HOST_MAX_SHARDS] threads;
    XdpWorkerCtx*[HOST_MAX_SHARDS] ctxs;

    for (int s = 0; s < sc; s++)
    {
        auto ctx = cast(XdpWorkerCtx*) calloc(1, XdpWorkerCtx.sizeof);
        auto conns = cast(XdpHttpConn*) calloc(cast(size_t) stride, XdpHttpConn.sizeof);
        if (ctx is null || conns is null)
            die("calloc failed");
        ctx.abi = abi;
        ctx.shard = s;
        ctx.fdBase = s * stride;
        ctx.listenFd = abi.shardListenFd(s);
        ctx.connCap = stride;
        ctx.conns = conns;
        foreach (j; 0 .. stride)
            conns[j].fd = -1;
        ctxs[s] = ctx;
    }

    for (int s = 1; s < sc; s++)
    {
        if (pthread_create(&threads[s], null, &xdpWorkerMain, ctxs[s]) != 0)
            die("pthread_create failed");
    }

    xdpWorkerMain(ctxs[0]);

    for (int s = 1; s < sc; s++)
        pthread_join(threads[s], null);
    for (int s = 0; s < sc; s++)
    {
        free(ctxs[s].conns);
        free(ctxs[s]);
    }
}

@trusted extern (C) private void* xdpWorkerMain(void* arg) @nogc nothrow
{
    auto w = cast(XdpWorkerCtx*) arg;
    const(FfmAbiTable)* abi = w.abi;
    int[256] evPairs;

    while (atomicLoad!(MemoryOrder.acq)(g_xdpStop) == 0u)
    {
        immutable int nEv = abi.pollEventsShard(w.shard, evPairs.ptr, 128);
        bool didWork = false;

        foreach (i; 0 .. nEv)
        {
            immutable int fd = evPairs[i * 2];
            if (fd == w.listenFd)
            {
                foreach (_; 0 .. 64)
                {
                    uint pip;
                    int pport;
                    immutable int cfd = abi.accept(w.listenFd, &pip, &pport);
                    if (cfd < 0)
                        break;
                    didWork = true;
                    immutable int slot = cfd - w.fdBase;
                    if (slot >= 0 && slot < w.connCap)
                    {
                        w.conns[slot].fd = cfd;
                        w.conns[slot].rxLen = 0;
                        w.conns[slot].pend = null;
                        w.conns[slot].pendOff = 0;
                        w.conns[slot].pendBody = null;
                        w.conns[slot].pendBodyOff = 0;
                        w.conns[slot].closeAfter = false;
                    }
                    else
                    {
                        abi.close(cfd);
                    }
                }
            }
            else
            {
                immutable int slot = fd - w.fdBase;
                if (slot >= 0 && slot < w.connCap && w.conns[slot].fd == fd)
                {
                    didWork = true;
                    if (!stepXdpConn(abi, w.conns[slot]))
                    {
                        abi.close(fd);
                        w.conns[slot].fd = -1;
                        w.conns[slot].rxLen = 0;
                        w.conns[slot].pend = null;
                        w.conns[slot].pendOff = 0;
                        w.conns[slot].pendBody = null;
                        w.conns[slot].pendBodyOff = 0;
                        w.conns[slot].closeAfter = false;
                    }
                }
            }
        }

        abi.flushTxShard(w.shard);
        if (!didWork)
            abi.waitShard(w.shard, 5_000_000L);
    }
    return null;
}

@trusted private bool stepXdpConn(const(FfmAbiTable)* abi, ref XdpHttpConn c) @nogc nothrow
{
    if ((c.pend.length > 0 || c.pendBody.length > 0) && !flushXdpReply(abi, c))
        return false;
    foreach (_; 0 .. 4)
    {
        if (c.pend.length > 0 || c.pendBody.length > 0)
            break;
        if (c.rxLen >= c.rx.length)
            return false;
        immutable long n = abi.recv(c.fd, c.rx.ptr + c.rxLen, c.rx.length - c.rxLen);
        if (n == -11) // -EAGAIN
            break;
        if (n <= 0)
            return false;
        c.rxLen += cast(size_t) n;
        if (!parseXdpRequests(c))
            return false;
    }
    if ((c.pend.length > 0 || c.pendBody.length > 0) && !flushXdpReply(abi, c))
        return false;
    if (c.pend.length == 0 && c.pendBody.length == 0 && c.closeAfter)
        return false;
    return true;
}

@trusted private bool flushXdpReply(const(FfmAbiTable)* abi, ref XdpHttpConn c) @nogc nothrow
{
    while (c.pendOff < c.pend.length)
    {
        immutable long n = abi.send(c.fd, c.pend.ptr + c.pendOff, c.pend.length - c.pendOff, 0);
        if (n == -11)
            return true;
        if (n <= 0)
            return false;
        c.pendOff += cast(size_t) n;
    }
    c.pend = null;
    c.pendOff = 0;
    while (c.pendBodyOff < c.pendBody.length)
    {
        immutable long n = abi.send(c.fd, c.pendBody.ptr + c.pendBodyOff,
                c.pendBody.length - c.pendBodyOff, 0);
        if (n == -11)
            return true;
        if (n <= 0)
            return false;
        c.pendBodyOff += cast(size_t) n;
    }
    c.pendBody = null;
    c.pendBodyOff = 0;
    return true;
}

private bool parseXdpRequests(ref XdpHttpConn c) @trusted @nogc nothrow
{
    if (c.rxLen < 4)
        return true;
    for (size_t i = 0; i + 3 < c.rxLen; i++)
    {
        if (c.rx[i] == '\r' && c.rx[i + 1] == '\n' && c.rx[i + 2] == '\r' && c.rx[i + 3] == '\n')
        {
            const(ubyte)[] block = c.rx[0 .. i];
            c.closeAfter = bytesContains(block, "Connection: close");
            c.pendBody = null;
            c.pendBodyOff = 0;
            if (bytesStartsWith(block, "GET / "))
                c.pend = cast(const(ubyte)[]) OK_REPLY;
            else if (bytesStartsWith(block, "POST /user "))
                c.pend = cast(const(ubyte)[]) OK_REPLY;
            else if (bytesStartsWith(block, "GET /blob/"))
            {
                const(ubyte)[] rest = block[10 .. $];
                uint kb = 0;
                size_t k = 0;
                bool ok = false;
                while (k < rest.length && rest[k] >= '0' && rest[k] <= '9')
                {
                    kb = kb * 10 + cast(uint)(rest[k] - '0');
                    k += 1;
                    ok = true;
                    if (kb > 1024)
                    {
                        ok = false;
                        break;
                    }
                }
                if (!ok || kb == 0 || (k < rest.length && rest[k] != ' '))
                    c.pend = cast(const(ubyte)[]) NOT_FOUND_REPLY;
                else
                {
                    ensureXdpBlob();
                    immutable size_t bodyLen = cast(size_t) kb * 1024UL;
                    immutable size_t hlen = writeXdpEchoHdr(c.reply[], bodyLen);
                    if (hlen == 0)
                        c.pend = cast(const(ubyte)[]) NOT_FOUND_REPLY;
                    else
                    {
                        c.pend = c.reply[0 .. hlen];
                        c.pendBody = g_xdpBlob[0 .. bodyLen];
                    }
                }
            }
            else if (bytesStartsWith(block, "GET /user/"))
            {
                const(ubyte)[] rest = block[10 .. $];
                size_t sp = 0;
                while (sp < rest.length && rest[sp] != ' ')
                    sp += 1;
                if (sp == 0 || sp > 128)
                    c.pend = cast(const(ubyte)[]) NOT_FOUND_REPLY;
                else
                {
                    size_t hlen = writeXdpEchoHdr(c.reply[], sp);
                    if (hlen == 0 || hlen + sp > c.reply.length)
                        c.pend = cast(const(ubyte)[]) NOT_FOUND_REPLY;
                    else
                    {
                        c.reply[hlen .. hlen + sp] = rest[0 .. sp];
                        c.pend = c.reply[0 .. hlen + sp];
                    }
                }
            }
            else
                c.pend = cast(const(ubyte)[]) NOT_FOUND_REPLY;
            c.pendOff = 0;
            immutable size_t consumed = i + 4;
            immutable size_t rem = c.rxLen - consumed;
            foreach (k; 0 .. rem)
                c.rx[k] = c.rx[consumed + k];
            c.rxLen = rem;
            return true;
        }
    }
    return true;
}

private size_t writeXdpEchoHdr(ubyte[] dst, size_t bodyLen) pure @nogc nothrow
{
    static immutable string PFX = "HTTP/1.1 200 OK\r\nContent-Length: ";
    static immutable string SFX = "\r\nConnection: keep-alive\r\n\r\n";
    char[20] num;
    size_t nd = 0;
    size_t v = bodyLen;
    if (v == 0)
        num[nd++] = '0';
    else
    {
        char[20] rev;
        size_t rn = 0;
        while (v != 0)
        {
            rev[rn++] = cast(char)('0' + (v % 10));
            v /= 10;
        }
        foreach (j; 0 .. rn)
            num[nd++] = rev[rn - 1 - j];
    }
    immutable size_t total = PFX.length + nd + SFX.length;
    if (total > dst.length)
        return 0;
    dst[0 .. PFX.length] = cast(const(ubyte)[]) PFX;
    dst[PFX.length .. PFX.length + nd] = cast(const(ubyte)[]) num[0 .. nd];
    dst[PFX.length + nd .. total] = cast(const(ubyte)[]) SFX;
    return total;
}

private bool bytesStartsWith(const(ubyte)[] hay, string pfx) pure @nogc nothrow
{
    if (hay.length < pfx.length)
        return false;
    foreach (i; 0 .. pfx.length)
        if (hay[i] != cast(ubyte) pfx[i])
            return false;
    return true;
}

private bool bytesContains(const(ubyte)[] hay, string needle) pure @nogc nothrow
{
    if (needle.length == 0 || hay.length < needle.length)
        return false;
    for (size_t i = 0; i + needle.length <= hay.length; i++)
        if (bytesStartsWith(hay[i .. $], needle))
            return true;
    return false;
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
