/// Integration test for XdpSteer (libxdp/libbpf dlopen) and discoverHostIf.
///
/// Always checks:
///   1. discoverHostIf reads MAC, IPv4, netmask, and default gateway on --if.
///   2. XdpSteer.inspectObject opens --bpf via libbpf.so.1 and finds the
///      netkraft_xdp_port_steer program and all three maps.
///
/// With --live-port <port> (requires root or CAP_BPF):
///   Attaches XdpSteer, opens AfXdpQueue on queue 0, registers xskFd, serves
///   a TCP echo listener over SocketShardT, prints READY, and pumps until
///   stopped or killed with SIGKILL (kernel BPF link auto-detach).
module netkraft.xdp_steer_veth;

import core.stdc.stdio : fflush, printf, stdout;
import core.stdc.stdlib : atoi, exit, free, malloc;
import core.stdc.string : memset;
import core.sys.posix.poll : poll, pollfd, POLLIN;
import netkraft.ffm.abi : FfmShardOpsT, ipv4ToBe;
import netkraft.meta.config : TestLimits;
import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.plat.host.af_xdp : AfXdpConfig, AfXdpQueue;
import netkraft.plat.host.time : monotonicNs;
import netkraft.plat.host.xdp_steer : DEFAULT_XDP_BPF_OBJ, HostIfInfo, XdpSteer, discoverHostIf;
import netkraft.posix.shard : SocketShardT;

@trusted void main(string[] args)
{
    string ifname;
    string bpfPath = DEFAULT_XDP_BPF_OBJ;
    int livePort = 0;

    for (size_t i = 1; i + 1 < args.length; i += 2)
    {
        if (args[i] == "--if")
            ifname = args[i + 1];
        else if (args[i] == "--bpf")
            bpfPath = args[i + 1];
        else if (args[i] == "--live-port")
            livePort = atoi(args[i + 1].ptr);
    }
    if (ifname.length == 0)
    {
        printf("usage: netkraft_xdp_steer_veth --if <iface> [--bpf <obj>] [--live-port <port>]\n");
        exit(2);
    }

    HostIfInfo info;
    if (!discoverHostIf(ifname, info) || !info.hasMac || !info.hasIp
            || !info.hasNetmask || !info.hasGateway)
    {
        printf("xdp_steer_veth: FAIL discoverHostIf (mac=%d ip=%d mask=%d gw=%d)\n",
                info.hasMac ? 1 : 0, info.hasIp ? 1 : 0,
                info.hasNetmask ? 1 : 0, info.hasGateway ? 1 : 0);
        exit(1);
    }
    if (info.ip != [10, 91, 0, 2] || info.netmask != [255, 255, 255, 0]
            || info.gateway != [10, 91, 0, 1])
    {
        printf("xdp_steer_veth: FAIL unexpected if info ip=%u.%u.%u.%u gw=%u.%u.%u.%u\n",
                info.ip[0], info.ip[1], info.ip[2], info.ip[3],
                info.gateway[0], info.gateway[1], info.gateway[2], info.gateway[3]);
        exit(1);
    }

    XdpSteer steer;
    if (!steer.inspectObject(bpfPath))
    {
        printf("xdp_steer_veth: FAIL inspectObject(%.*s)\n",
                cast(int) bpfPath.length, bpfPath.ptr);
        exit(1);
    }

    if (livePort <= 0)
    {
        printf("xdp_steer_veth: PASS (discoverHostIf + libbpf.so.1 inspect)\n");
        fflush(stdout);
        return;
    }

    if (livePort > 65535)
    {
        printf("xdp_steer_veth: FAIL bad --live-port %d\n", livePort);
        exit(2);
    }

    runLiveEcho(ifname, bpfPath, info, cast(ushort) livePort);
}

@trusted private void runLiveEcho(const(char)[] ifname, const(char)[] bpfPath,
        const ref HostIfInfo info, ushort port)
{
    XdpSteer steer;
    if (!steer.attach(ifname, bpfPath, ipv4ToBe(info.ip), false))
    {
        printf("xdp_steer_veth: FAIL steer.attach(%.*s)\n",
                cast(int) ifname.length, ifname.ptr);
        exit(1);
    }
    scope (exit)
        steer.detach();

    if (!steer.addTcpPort(port))
    {
        printf("xdp_steer_veth: FAIL addTcpPort(%u)\n", cast(uint) port);
        exit(1);
    }

    AfXdpConfig xcfg;
    xcfg.frameSize = 4096;
    xcfg.numFrames = 256;
    xcfg.rxRingSize = 64;
    xcfg.txRingSize = 64;
    xcfg.fillRingSize = 128;
    xcfg.compRingSize = 64;
    xcfg.forceCopy = false;
    xcfg.useNeedWakeup = true;

    AfXdpQueue q;
    if (!q.open(ifname, 0, xcfg))
    {
        printf("xdp_steer_veth: FAIL AfXdpQueue.open(%.*s)\n",
                cast(int) ifname.length, ifname.ptr);
        exit(1);
    }
    scope (exit)
        q.close();

    if (!steer.registerXsk(0, q.xskFd()))
    {
        printf("xdp_steer_veth: FAIL registerXsk\n");
        exit(1);
    }

    alias Ops = FfmShardOpsT!TestLimits;
    auto sh = cast(SocketShardT!TestLimits*) malloc(SocketShardT!TestLimits.sizeof);
    if (sh is null)
        exit(1);
    scope (exit)
        free(sh);
    memset(sh, 0, SocketShardT!TestLimits.sizeof);

    Ipv4Config icfg;
    icfg.localIp = info.ip;
    icfg.netmask = info.netmask;
    icfg.gateway = info.gateway;
    icfg.localMac = info.mac;
    if (!(*sh).init(0, 1, icfg))
        exit(1);

    immutable int lfd = Ops.socketTcp(*sh);
    if (lfd < 0 || Ops.bind(*sh, lfd, ipv4ToBe(info.ip), port) != 0
            || Ops.listen(*sh, lfd, 4) != 0)
    {
        printf("xdp_steer_veth: FAIL listen on %u\n", cast(uint) port);
        exit(1);
    }

    printf("READY backend=%u\n", cast(uint) steer.backend());
    fflush(stdout);

    int[8] clientFds = -1;
    ubyte[2048] buf;
    immutable ulong startNs = monotonicNs();

    while (true)
    {
        pollfd pfd = {q.xskFd(), POLLIN, 0};
        poll(&pfd, 1, 2);
        immutable ulong nowMs = (monotonicNs() - startNs) / 1_000_000UL;
        sh.pumpQueue(q, nowMs, 32);

        uint peerIp;
        int peerPort;
        int cfd = Ops.accept(*sh, lfd, &peerIp, &peerPort);
        if (cfd >= 0)
        {
            bool stored = false;
            foreach (ref slot; clientFds)
            {
                if (slot < 0)
                {
                    slot = cfd;
                    stored = true;
                    break;
                }
            }
            if (!stored)
                Ops.close(*sh, q, cfd, nowMs);
        }

        foreach (ref slot; clientFds)
        {
            if (slot < 0)
                continue;
            immutable long n = Ops.recv(*sh, slot, buf.ptr, buf.length);
            if (n > 0)
                Ops.send(*sh, q, slot, buf.ptr, cast(size_t) n, nowMs, 1);
            else if (n == 0 || (n < 0 && n != -11))
            {
                Ops.close(*sh, q, slot, nowMs);
                slot = -1;
            }
        }
    }
}
