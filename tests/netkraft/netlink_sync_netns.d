/// Live Linux netns integration test for NetlinkSync and NetlinkSyncBus.
///
/// Opens a NETLINK_ROUTE socket on a veth interface, signals READY, verifies
/// kernel IPv4/IPv6 route and neighbor additions propagate to 2 SocketShardT
/// shards, signals PHASE1_OK, and verifies deletions propagate cleanly.
module netkraft.netlink_sync_netns;

import core.stdc.stdio : fflush, fprintf, printf, stderr, stdout;
import core.stdc.string : strcmp, strlen;
import core.sys.posix.time : nanosleep, timespec;
import netkraft.meta.config : TestLimits;
import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.net.ipv6.dispatch : Ipv6Config;
import netkraft.plat.host.netlink_sync : NetlinkEvent, NetlinkSync, NetlinkSyncBus;
import netkraft.plat.host.time : monotonicNs;
import netkraft.posix.shard : SocketShardT;

private void sleepMs(uint ms) @trusted @nogc nothrow
{
    timespec req;
    req.tv_sec = ms / 1000;
    req.tv_nsec = cast(long)(ms % 1000) * 1_000_000L;
    nanosleep(&req, null);
}

private void drainNl(ref NetlinkSync nl, ref NetlinkSyncBus bus,
        ref SocketShardT!TestLimits[2] shards, ulong nowMs) @trusted @nogc nothrow
{
    NetlinkEvent[32] evs;
    foreach (_; 0 .. 16)
    {
        immutable size_t n = nl.poll(evs[]);
        if (n == 0)
            break;
        foreach (i; 0 .. n)
            bus.broadcast(evs[i]);
    }
    foreach (ushort s; 0 .. 2)
        bus.drainTo(s, shards[s], nowMs);
}

extern (C) int main(int argc, char** argv) @trusted @nogc nothrow
{
    const(char)* ifname = null;
    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "--if") == 0 && i + 1 < argc)
            ifname = argv[++i];
    }
    if (ifname is null || ifname[0] == '\0')
    {
        fprintf(stderr, "usage: netkraft_netlink_sync_netns --if <ifname>\n");
        return 2;
    }

    Ipv4Config cfg4;
    cfg4.localIp = [10, 94, 0, 2];
    cfg4.netmask = [255, 255, 255, 0];
    cfg4.localMac = [0x02, 0x00, 0x00, 0x00, 0x94, 0x02];
    Ipv6Config cfg6;
    cfg6.localIp = [0xFD, 0x00, 0x00, 0x94, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    cfg6.prefixLen = 64;
    cfg6.localMac = cfg4.localMac;

    SocketShardT!TestLimits[2] shards;
    if (!shards[0].init(0, 2, cfg4) || !shards[1].init(1, 2, cfg4)
            || !shards[0].initV6(cfg6) || !shards[1].initV6(cfg6))
    {
        fprintf(stderr, "netlink_sync_netns: shard init failed\n");
        return 1;
    }

    NetlinkSync nl;
    if (!nl.open(ifname[0 .. strlen(ifname)]))
    {
        fprintf(stderr, "netlink_sync_netns: failed to open netlink for %s\n", ifname);
        return 1;
    }
    scope (exit)
        nl.close();

    NetlinkSyncBus bus;
    bus.init(2);

    if (!nl.requestDump())
    {
        fprintf(stderr, "netlink_sync_netns: failed to start initial dump\n");
        return 1;
    }

    // Verify 4-stage dump learns pre-existing IPv4 route and IPv6 neighbor.
    static immutable ubyte[4] preDst4 = [10, 211, 0, 42];
    static immutable ubyte[4] gw4 = [10, 94, 0, 1];
    static immutable ubyte[16] preNeigh6 = [0xFD, 0x00, 0x00, 0x94, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88];
    static immutable ubyte[6] preMac6 = [0x02, 0x88, 0x77, 0x66, 0x55, 0x44];
    immutable ulong td = monotonicNs();
    bool dumpOk = false;
    while ((monotonicNs() - td) < 5_000_000_000UL)
    {
        immutable ulong nowMs = (monotonicNs() - td) / 1_000_000UL + 50;
        drainNl(nl, bus, shards, nowMs);
        bool ok = true;
        foreach (s; 0 .. 2)
        {
            auto r4 = shards[s].stack.routes.lookup(preDst4);
            if (!r4.found || r4.nextHop != gw4)
                ok = false;
            immutable ptrdiff_t n6 = shards[s].stack6.ndp.findSlot(preNeigh6);
            if (n6 < 0 || shards[s].stack6.ndp.entries[n6].mac != preMac6)
                ok = false;
        }
        if (ok)
        {
            dumpOk = true;
            break;
        }
        sleepMs(10);
    }
    if (!dumpOk)
    {
        fprintf(stderr, "netlink_sync_netns: timeout waiting for 4-stage dump\n");
        return 1;
    }

    printf("READY\n");
    fflush(stdout);

    static immutable ubyte[4] dst4 = [10, 210, 0, 42];
    static immutable ubyte[4] neigh4 = [10, 94, 0, 99];
    static immutable ubyte[6] mac4 = [0x02, 0x99, 0x88, 0x77, 0x66, 0x55];
    static immutable ubyte[16] dst6 = [0x20, 0x01, 0x0D, 0xB8, 0x00, 0x94, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    static immutable ubyte[16] gw6 = [0xFD, 0x00, 0x00, 0x94, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    static immutable ubyte[16] neigh6 = [0xFD, 0x00, 0x00, 0x94, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];
    static immutable ubyte[6] mac6 = [0x02, 0x66, 0x55, 0x44, 0x33, 0x22];

    immutable ulong t0 = monotonicNs();
    bool phase1 = false;
    while ((monotonicNs() - t0) < 5_000_000_000UL)
    {
        immutable ulong nowMs = (monotonicNs() - t0) / 1_000_000UL + 100;
        drainNl(nl, bus, shards, nowMs);
        bool ok = true;
        foreach (s; 0 .. 2)
        {
            auto r4 = shards[s].stack.routes.lookup(dst4);
            if (!r4.found || r4.nextHop != gw4 || r4.mtu != 1420)
                ok = false;
            ubyte[6] gotMac4;
            if (!shards[s].stack.arp.lookup(neigh4, nowMs, gotMac4) || gotMac4 != mac4)
                ok = false;
            auto r6 = shards[s].stack6.routes.lookup(dst6);
            if (!r6.found || r6.nextHop != gw6)
                ok = false;
            immutable ptrdiff_t n6 = shards[s].stack6.ndp.findSlot(neigh6);
            if (n6 < 0 || shards[s].stack6.ndp.entries[n6].mac != mac6)
                ok = false;
        }
        if (ok)
        {
            phase1 = true;
            break;
        }
        sleepMs(10);
    }
    if (!phase1)
    {
        fprintf(stderr, "netlink_sync_netns: timeout waiting for route/neigh additions\n");
        return 1;
    }

    printf("PHASE1_OK\n");
    fflush(stdout);

    immutable ulong t1 = monotonicNs();
    bool phase2 = false;
    while ((monotonicNs() - t1) < 5_000_000_000UL)
    {
        immutable ulong nowMs = (monotonicNs() - t0) / 1_000_000UL + 100;
        drainNl(nl, bus, shards, nowMs);
        bool ok = true;
        foreach (s; 0 .. 2)
        {
            if (shards[s].stack.routes.lookup(dst4).found)
                ok = false;
            ubyte[6] gotMac4;
            if (shards[s].stack.arp.lookup(neigh4, nowMs, gotMac4))
                ok = false;
            if (shards[s].stack6.routes.lookup(dst6).found)
                ok = false;
            if (shards[s].stack6.ndp.hasEntry(neigh6))
                ok = false;
        }
        if (ok)
        {
            phase2 = true;
            break;
        }
        sleepMs(10);
    }
    if (!phase2)
    {
        fprintf(stderr, "netlink_sync_netns: timeout waiting for route/neigh deletions\n");
        return 1;
    }

    printf("netlink_sync_netns: PASS\n");
    return 0;
}
