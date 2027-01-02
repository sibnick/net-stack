/// Multi-shard Linux HostShardRuntime and FFM v5 C ABI tests.
///
/// Exercises all 26 slots of struct netkraft_ffm_abi v5 across 4 loopback
/// shards, validates multi-threaded wait_shard / wakeup_shard under TSan,
/// and verifies netkraft_host_init_from_env() + clean shutdown/re-init.
module netkraft.host_ffm_linux;

import core.atomic : MemoryOrder, atomicLoad, atomicStore;
import core.sys.posix.stdlib : setenv, unsetenv;
import core.sys.posix.pthread : pthread_create, pthread_join, pthread_t;
import core.sys.posix.time : nanosleep, timespec;
import netkraft.ffm.abi : FfmAbiTable, NK_FFM_MAGIC, NK_FFM_V7_SIZE,
    NK_FFM_V8_SIZE, NK_FFM_V9_SIZE, NK_FFM_VERSION_7, NK_FFM_VERSION_8,
    NK_FFM_VERSION_9, FfmUdpMeta, ipv4ToBe;
import netkraft.ffm.registry : netkraft_ffm_is_active;
import netkraft.plat.host.shard_runtime : HostFfmOps,
    NK_HOST_BACKEND_LOOPBACK, NetkraftHostConfig,
    NetkraftHostConfigPolicy, netkraft_host_config_policy, netkraft_host_init,
    netkraft_host_init_from_env,
    netkraft_host_listen_replica, netkraft_host_shutdown,
    netkraft_host_test_socket_on_shard, netkraft_host_udp_replica;
import netkraft.plat.host.time : monotonicNs;

private struct WaitArg
{
    const(FfmAbiTable)* abi;
    int shard;
    long timeoutNs;
    int rc;
    ulong elapsedNs;
    shared uint entered;
}

extern (C) private void* waitThread(void* raw) @trusted @nogc nothrow
{
    auto a = cast(WaitArg*) raw;
    immutable ulong t0 = monotonicNs();
    atomicStore!(MemoryOrder.rel)(a.entered, 1u);
    a.rc = a.abi.waitShard(a.shard, a.timeoutNs);
    a.elapsedNs = monotonicNs() - t0;
    return null;
}

private void sleepMs(uint ms) @trusted @nogc nothrow
{
    timespec req;
    req.tv_sec = ms / 1000;
    req.tv_nsec = cast(long)(ms % 1000) * 1_000_000L;
    nanosleep(&req, null);
}

@("HostShardRuntime: all 26 FFM v5 slots across 4 loopback shards")
@trusted unittest
{
    netkraft_host_shutdown();
    scope (exit)
        netkraft_host_shutdown();

    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 4;
    cfg.spin_us = 10;

    // Invalid config rejected cleanly.
    NetkraftHostConfig bad = cfg;
    bad.struct_size = 8;
    assert(netkraft_host_init(&bad) is null);
    bad = cfg;
    bad.queues = 99;
    assert(netkraft_host_init(&bad) is null);

    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    assert(abi.magic == NK_FFM_MAGIC);
    assert(abi.version_ == NK_FFM_VERSION_9);
    assert(abi.structSize == NK_FFM_V9_SIZE);

    // Double init refused while running.
    assert(netkraft_host_init(&cfg) is null);

    // Slots 0..4: diagnostics, clock, activate, localIp.
    assert(abi.ping(17, 25) == 42);
    static immutable ubyte[4] bytes = [1, 2, 3, 4];
    assert(abi.sumBytes(bytes.ptr, bytes.length) == 10);
    assert(abi.clockMs() >= 0);
    assert(abi.activate() == 0);
    assert(netkraft_ffm_is_active() == 1);
    static immutable ubyte[4] expectIp = [10, 88, 0, 2];
    assert(abi.localIp() == ipv4ToBe(expectIp));

    // Slots 16..17: shard discovery.
    assert(abi.shardCount() == 4);
    assert(abi.fdStride() == HostFfmOps.FD_STRIDE);
    assert(abi.fdStride() == 16448);

    // Slots 5..7 + 18: socket, bind, listen fan-out across all 4 shards.
    immutable int lfd = abi.socketTcp();
    assert(lfd >= 0);
    assert(abi.bind(lfd, 0, 3000) == 0);
    assert(abi.listen(lfd, 64) == 0);
    assert(abi.listen(lfd, 64) == 0); // re-listen updates the backlog (ticket ddc7bebc9c)

    foreach (int s; 0 .. 4)
    {
        immutable int sfd = abi.shardListenFd(s);
        assert(sfd >= s * HostFfmOps.FD_STRIDE);
        assert(sfd < (s + 1) * HostFfmOps.FD_STRIDE);
    }
    assert(abi.shardListenFd(4) == -1);

    // Slots 8..15 + 19 + 22..23: accept, recv, send, shutdownWr, ready, flush, poll, yield, close.
    uint pip;
    int pport;
    assert(abi.accept(lfd, &pip, &pport) == -11); // -EAGAIN
    ubyte[8] rx;
    assert(abi.recv(999999, rx.ptr, rx.length) == -22);
    assert(abi.send(999999, bytes.ptr, bytes.length, 1) == -22);
    assert(abi.shutdownWr(999999) == -22);
    assert(abi.ready(lfd) >= 0);
    // Slots 24..25 (v5): argument and fd validation. The loopback
    // connect lifecycle has its own unittest below.
    assert(abi.connect(lfd, 0x0A580002, -1) == -22);
    assert(abi.connect(lfd, 0x0A580002, 70000) == -22);
    assert(abi.connect(999999, 0x0A580002, 7000) == -22);
    assert(abi.soError(999999) == -22);
    assert(abi.soError(lfd) == 0);
    // v8 slot 37 on this v4-only runtime: the wildcard listener
    // answers ::ffff:<stack v4 address>, never the mapped wildcard.
    // A ::ffff:0.0.0.0 name would hand an app a dial target that
    // leaves the v4 connect policy (ticket ee381e295a).
    ubyte[16] wl6;
    int wlPort = 0;
    assert(abi.localAddr6(lfd, wl6.ptr, &wlPort) == 0);
    assert(wlPort == 3000);
    static immutable ubyte[16] mappedStack = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 10, 88, 0, 2
    ];
    assert(wl6 == mappedStack);
    assert(abi.flushTx() >= 0);
    foreach (int s; 0 .. 4)
        assert(abi.flushTxShard(s) >= 0);

    int[32] ev;
    assert(abi.pollEvents(ev.ptr, 16) >= 0);
    foreach (int s; 0 .. 4)
        assert(abi.pollEventsShard(s, ev.ptr, 16) >= 0);
    assert(abi.idleYield() == 0);

    // Ticket f51d0f4df6: closing the listener propagates to the
    // replicas. Closing the shard-0 socket closes the secondary
    // replicas and clears the registry, so shard 1..3 report -1 and
    // a second close of the dead primary slot is a clean -EINVAL.
    assert(abi.close(abi.shardListenFd(0)) == 0);
    foreach (int s; 1 .. 4)
        assert(abi.shardListenFd(s) == -1);
    assert(abi.close(abi.shardListenFd(0)) == -22);

    // Idempotent shutdown.
    assert(netkraft_host_shutdown() == 0);
    assert(netkraft_host_shutdown() == 0);
}

@("HostShardRuntime: adaptive wait_shard/wakeup_shard and init_from_env")
@trusted unittest
{
    netkraft_host_shutdown();
    scope (exit)
    {
        netkraft_host_shutdown();
        unsetenv("NETKRAFT_BACKEND");
        unsetenv("NETKRAFT_QUEUES");
        unsetenv("NETKRAFT_SPIN_US");
        unsetenv("NETKRAFT_RING_KB");
    }

    setenv("NETKRAFT_BACKEND", "loopback", 1);
    setenv("NETKRAFT_QUEUES", "2", 1);
    setenv("NETKRAFT_SPIN_US", "50", 1);
    setenv("NETKRAFT_RING_KB", "256", 1);

    const(FfmAbiTable)* abi = netkraft_host_init_from_env();
    assert(abi !is null);
    assert(abi.shardCount() == 2);

    // Invalid shard and zero timeout checks.
    assert(abi.waitShard(-1, 1_000_000) == -1);
    assert(abi.waitShard(2, 1_000_000) == -1);
    assert(abi.waitShard(0, 0) == 0);
    assert(abi.wakeupShard(-1) == -1);
    assert(abi.wakeupShard(2) == -1);

    // Cross-thread wakeup wakes parked waitShard well before 500 ms timeout.
    WaitArg warg;
    warg.abi = abi;
    warg.shard = 1;
    warg.timeoutNs = 500_000_000L;

    pthread_t tid;
    assert(pthread_create(&tid, null, &waitThread, &warg) == 0);
    while (atomicLoad!(MemoryOrder.acq)(warg.entered) == 0u)
        sleepMs(1);
    sleepMs(10);
    assert(abi.wakeupShard(1) == 0);
    assert(pthread_join(tid, null) == 0);
    assert(warg.rc == 1);
    assert(warg.elapsedNs < 250_000_000UL);

    // Pure timeout returns 0.
    assert(abi.waitShard(0, 5_000_000L) == 0);
}

// Ticket 014f621ccc: JSON config file precedence pin. The file sets
// queues, spin, ports, and two targets. The env sets spin only. The
// env value must win per key, the file values must apply for the
// rest, and the policy export must report them. A malformed file
// must fail init and publish no policy.
@("HostShardRuntime: NETKRAFT_CONFIG feeds init and the policy export")
@trusted unittest
{
    import core.stdc.stdio : FILE, fclose, fopen, fputs, remove;

    netkraft_host_shutdown();
    scope (exit)
    {
        netkraft_host_shutdown();
        unsetenv("NETKRAFT_CONFIG");
        unsetenv("NETKRAFT_BACKEND");
        unsetenv("NETKRAFT_QUEUES");
        unsetenv("NETKRAFT_SPIN_US");
        remove("/tmp/nk_host_ffm_cfg.json");
    }
    unsetenv("NETKRAFT_BACKEND");
    unsetenv("NETKRAFT_QUEUES");

    enum path = "/tmp/nk_host_ffm_cfg.json";
    FILE* f = fopen(path.ptr, "w");
    assert(f !is null);
    assert(fputs(`{"queues": 2, "spin_us": 42, "ports": [3000, 3001],`
            ~ ` "connect_targets": ["10.88.0.0/24", "2001:db8::/32"]}`, f) >= 0);
    assert(fclose(f) == 0);
    assert(setenv("NETKRAFT_CONFIG", path, 1) == 0);
    assert(setenv("NETKRAFT_SPIN_US", "17", 1) == 0);

    const(FfmAbiTable)* abi = netkraft_host_init_from_env();
    assert(abi !is null);
    assert(abi.shardCount() == 2); // queues comes from the file
    const(NetkraftHostConfigPolicy)* pol = netkraft_host_config_policy();
    assert(pol !is null);
    assert(pol.struct_size == cast(uint) NetkraftHostConfigPolicy.sizeof);
    assert(pol.spin_us == 17); // env NETKRAFT_SPIN_US won per key
    assert(pol.spin_set == 1);
    assert(pol.port_count == 2 && pol.ports[0] == 3000 && pol.ports[1] == 3001);
    assert(pol.target4_count == 1);
    assert(pol.target4_ip_be[0] == 0x0A580000 && pol.target4_len[0] == 24);
    assert(pol.target6_count == 1 && pol.target6_len[0] == 32);
    assert(pol.target6_ip[0] == 0x20 && pol.target6_ip[1] == 0x01);
    assert(pol.target6_ip[2] == 0x0D && pol.target6_ip[3] == 0xB8);
    assert(pol.backend_active == 0); // no backend key: loopback

    // A malformed file fails init and publishes no policy.
    netkraft_host_shutdown();
    f = fopen(path.ptr, "w");
    assert(f !is null);
    assert(fputs(`{"nope": 1}`, f) >= 0);
    assert(fclose(f) == 0);
    assert(netkraft_host_init_from_env() is null);
    assert(netkraft_host_config_policy() is null);
}

@("HostShardRuntime: FFM v7 UDP slots on loopback")
@trusted unittest
{
    netkraft_host_shutdown();
    scope (exit)
        netkraft_host_shutdown();

    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 1;
    cfg.spin_us = 10;

    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    assert(abi.version_ == NK_FFM_VERSION_9);
    assert(abi.socketUdp !is null && abi.bindAddr !is null && abi.connectAddr !is null);
    assert(abi.sendtoMeta !is null && abi.recvfromMeta !is null);
    assert(abi.setSockopt !is null && abi.getMtu !is null);

    ubyte[16] self;
    self[0 .. 4] = [10, 88, 0, 2];

    immutable int srv = abi.socketUdp(0);
    immutable int cli = abi.socketUdp(0);
    assert(srv >= 0 && cli >= 0);
    assert(abi.bindAddr(srv, self.ptr, 0, 5300) == 0);
    assert(abi.bindAddr(999999, self.ptr, 0, 5301) == -22);
    assert(abi.bindAddr(cli, self.ptr, 0, 70000) == -22);
    assert(abi.connectAddr(cli, self.ptr, 1, 5300) == 0);
    ubyte[16] zero16;
    assert(abi.connectAddr(cli, zero16.ptr, 1, 0) == 0); // AF_UNSPEC disconnect
    assert(abi.getMtu(srv) == 1500);
    assert(abi.getMtu(999999) == -22);
    int reuse = 1;
    assert(abi.setSockopt(srv, 1, 2, &reuse, reuse.sizeof) == 0);
    assert(abi.setSockopt(srv, 1, 15, &reuse, reuse.sizeof) == 0); // SO_REUSEPORT
    assert(abi.setSockopt(srv, 1, 99, &reuse, reuse.sizeof) == -92); // unsupported opt
    assert(abi.setSockopt(999999, 1, 2, &reuse, reuse.sizeof) == -22);

    // Empty queue reports EAGAIN.
    ubyte[64] rx;
    FfmUdpMeta rm;
    assert(abi.recvfromMeta(srv, rx.ptr, rx.length, &rm) == -11);

    // Unknown meta flags are rejected; tos/ttl are forwarded.
    static immutable ubyte[5] payload = [1, 2, 3, 4, 5];
    FfmUdpMeta sm;
    sm.peerIp[0 .. 4] = self[0 .. 4];
    sm.peerPort = 5300;
    sm.flags = 0x80;
    assert(abi.sendtoMeta(cli, payload.ptr, payload.length, &sm) == -95);
    sm.flags = 0;
    sm.tos = 8;

    long sent = -1;
    foreach (nLoop; 0 .. 2000)
    {
        sent = abi.sendtoMeta(cli, payload.ptr, payload.length, &sm);
        if (sent != -11)
            break;
        int[16] ev;
        abi.pollEventsShard(0, ev.ptr, 8);
        sleepMs(1);
    }
    assert(sent == 5);

    long got = -1;
    foreach (nLoop; 0 .. 2000)
    {
        int[16] ev;
        abi.pollEventsShard(0, ev.ptr, 8);
        got = abi.recvfromMeta(srv, rx.ptr, rx.length, &rm);
        if (got != -11)
            break;
        sleepMs(1);
    }
    assert(got == 5);
    assert(rx[0 .. 5] == payload[]);
    assert(rm.isIpv6 == 0 && rm.origLen == 5 && rm.flags == 0);
    assert(rm.peerIp[0 .. 4] == self[0 .. 4]);
    assert(rm.localIp[0 .. 4] == self[0 .. 4]);
    assert(rm.localPort == 5300);
    assert(rm.peerPort >= 49152);
    assert(rm.ttl != 0);
    assert(abi.close(srv) == 0);
    assert(abi.close(cli) == 0);
}

@("HostShardRuntime: multi-shard UDP bind replication and netkraft_host_udp_replica")
@trusted unittest
{
    netkraft_host_shutdown();
    scope (exit)
        netkraft_host_shutdown();

    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 4;
    cfg.spin_us = 10;
    cfg.udp_ring_pkts = 64;

    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);

    ubyte[16] self;
    self[0 .. 4] = [10, 88, 0, 2];
    immutable int ufd = abi.socketUdp(0);
    assert(ufd >= 0);
    assert(abi.bindAddr(ufd, self.ptr, 0, 4433) == 0);
    foreach (int s; 1 .. 4)
    {
        immutable int rfd = netkraft_host_udp_replica(ufd, s);
        assert(rfd >= s * HostFfmOps.FD_STRIDE);
        assert(rfd < (s + 1) * HostFfmOps.FD_STRIDE);
    }
    assert(netkraft_host_udp_replica(ufd, 0) == -1);
    assert(netkraft_host_udp_replica(ufd, 4) == -1);
    assert(netkraft_host_udp_replica(999999, 1) == -1);
}

@("HostShardRuntime: FFM v5 connect lifecycle on loopback")
@trusted unittest
{
    import core.stdc.stdio : fprintf, stderr;

    netkraft_host_shutdown();
    scope (exit)
        netkraft_host_shutdown();

    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 1;
    cfg.spin_us = 10;

    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    assert(abi.connect !is null);
    assert(abi.soError !is null);

    static immutable ubyte[4] selfIp = [10, 88, 0, 2];
    immutable uint selfBe = ipv4ToBe(selfIp);

    // Bad-fd and bad-argument paths answer before any state moves.
    immutable int lfd = abi.socketTcp();
    assert(lfd >= 0);
    assert(abi.bind(lfd, 0, 4100) == 0);
    assert(abi.listen(lfd, 16) == 0);
    assert(abi.connect(999999, selfBe, 4100) == -22);
    assert(abi.connect(lfd, selfBe, -5) == -22);
    assert(abi.connect(lfd, selfBe, 70000) == -22);
    assert(abi.soError(999999) == -22);

    // Success: the client SYN loops back into the same stack, the
    // listener answers, and the pump completes the handshake.
    immutable int cfd = abi.socketTcp();
    assert(cfd >= 0);
    assert(abi.connect(cfd, selfBe, 4100) == -115); // -EINPROGRESS
    assert(abi.soError(cfd) == 0);

    bool established = false;
    int sfd = -1;
    int[16] ev;
    foreach (nLoop; 0 .. 2000)
    {
        immutable int n = abi.pollEventsShard(0, ev.ptr, 8);
        assert(n >= 0);
        foreach (int k; 0 .. n)
        {
            immutable int fd = ev[k * 2];
            immutable int mask = ev[k * 2 + 1];
            if (fd == cfd && (mask & 2) != 0) // writable: connected
                established = true;
            if (fd == lfd && (mask & 1) != 0 && sfd < 0)
                sfd = abi.accept(lfd, null, null);
        }
        if (established && sfd >= 0)
            break;
        sleepMs(1);
    }
    assert(established); // completion reports writable
    assert(sfd >= 0);
    assert(abi.soError(cfd) == 0);
    uint pip;
    int pport;
    assert(abi.accept(lfd, &pip, &pport) == -11); // backlog drained
    immutable int afd = sfd;

    ubyte[8] msg = [1, 2, 3, 4, 5, 6, 7, 8];
    assert(abi.send(cfd, msg.ptr, msg.length, 1) == 8);
    long got = -1;
    ubyte[8] rx;
    foreach (nLoop; 0 .. 2000)
    {
        abi.pollEventsShard(0, ev.ptr, 8);
        got = abi.recv(afd, rx.ptr, rx.length);
        if (got == 8)
            break;
        sleepMs(1);
    }
    assert(got == 8);
    assert(rx == msg);
    assert(abi.pendingBytes(afd) == 0); // drained (v6 slot 28)
    assert(abi.pendingBytes(999999) == -22); // unknown fd
    assert(abi.send(afd, msg.ptr, 1, 1) == 1);
    long pend = 0;
    foreach (nLoop; 0 .. 2000)
    {
        abi.pollEventsShard(0, ev.ptr, 8);
        pend = abi.pendingBytes(cfd);
        if (pend == 1)
            break;
        sleepMs(1);
    }
    assert(pend == 1); // queued byte count for the reply
    got = -1;
    foreach (nLoop; 0 .. 2000)
    {
        abi.pollEventsShard(0, ev.ptr, 8);
        got = abi.recv(cfd, rx.ptr, rx.length);
        if (got == 1)
            break;
        sleepMs(1);
    }
    assert(got == 1);
    assert(abi.pendingBytes(cfd) == 0); // drain clears the count

    // Refused: no listener owns the port, the stack answers the
    // looped SYN with RST, and soError reports ECONNREFUSED (111).
    immutable int rfd = abi.socketTcp();
    assert(rfd >= 0);
    assert(abi.connect(rfd, selfBe, 4199) == -115);
    int soerr = 0;
    foreach (nLoop; 0 .. 5000)
    {
        abi.pollEventsShard(0, ev.ptr, 8);
        soerr = abi.soError(rfd);
        if (soerr != 0)
            break;
        sleepMs(1);
    }
    if (soerr == 0)
        fprintf(stderr, "connect refused test: soError stayed 0\n");
    assert(soerr == 111); // ECONNREFUSED
    assert(abi.ready(rfd) & 4); // ERROR set
    assert(abi.ready(rfd) & 1); // readable: drain the error

    assert(abi.close(cfd) == 0);
    assert(abi.close(afd) == 0);
    assert(abi.close(rfd) == 0);
    assert(abi.close(lfd) == 0);
}

// Ticket ee381e295a: a true IPv6 active open through the v8
// connect6 slot. The loopback backend returns every frame to the
// same runtime, so the neighbor solicit, its advertisement, and the
// SYN all complete inside one stack. Semantics match the v4
// lifecycle above: -EINPROGRESS, writable on completion, and
// ECONNREFUSED on a closed port, under the same timers.
@("HostShardRuntime: FFM v8 connect6 lifecycle on loopback")
@trusted unittest
{
    import core.stdc.stdio : fprintf, stderr;

    netkraft_host_shutdown();
    scope (exit)
    {
        unsetenv("NETKRAFT_IP6");
        netkraft_host_shutdown();
    }

    assert(setenv("NETKRAFT_IP6", "::1", 1) == 0);
    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 1;
    cfg.spin_us = 10;

    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    assert(abi.connect6 !is null);
    assert(abi.localAddr6 !is null);

    static immutable ubyte[16] self6 = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    ];
    static immutable ubyte[16] zero6;

    // Bad-fd and bad-argument paths answer before any state moves.
    immutable int lfd = abi.socketTcp();
    assert(lfd >= 0);
    assert(abi.bind(lfd, 0, 4321) == 0);
    assert(abi.listen(lfd, 16) == 0);
    assert(abi.connect6(999999, self6.ptr, 4321) == -22);
    assert(abi.connect6(lfd, null, 4321) == -22);
    assert(abi.connect6(lfd, self6.ptr, -5) == -22);
    assert(abi.connect6(lfd, self6.ptr, 70000) == -22);
    assert(abi.connect6(lfd, zero6.ptr, 4321) == -22); // :: has no dial

    // Success: the client SYN waits on the neighbor resolution of
    // the stack's own address. The advertisement arrives, the ingest
    // pull re-clocks the SYN, and the listener answers.
    immutable int cfd = abi.socketTcp();
    assert(cfd >= 0);
    assert(abi.connect6(cfd, self6.ptr, 4321) == -115); // -EINPROGRESS
    assert(abi.soError(cfd) == 0);

    bool established = false;
    int sfd = -1;
    int[16] ev;
    foreach (nLoop; 0 .. 2000)
    {
        immutable int n = abi.pollEventsShard(0, ev.ptr, 8);
        assert(n >= 0);
        foreach (int k; 0 .. n)
        {
            immutable int fd = ev[k * 2];
            immutable int mask = ev[k * 2 + 1];
            if (fd == cfd && (mask & 2) != 0) // writable: connected
                established = true;
            if (fd == lfd && (mask & 1) != 0 && sfd < 0)
                sfd = abi.accept(lfd, null, null);
        }
        if (established && sfd >= 0)
            break;
        sleepMs(1);
    }
    assert(established); // completion reports writable
    assert(sfd >= 0);
    assert(abi.soError(cfd) == 0);
    immutable int afd = sfd;

    ubyte[6] msg = [9, 8, 7, 6, 5, 4];
    assert(abi.send(cfd, msg.ptr, msg.length, 1) == 6);
    long got = -1;
    ubyte[6] rx;
    foreach (nLoop; 0 .. 2000)
    {
        abi.pollEventsShard(0, ev.ptr, 8);
        got = abi.recv(afd, rx.ptr, rx.length);
        if (got == 6)
            break;
        sleepMs(1);
    }
    assert(got == 6);
    assert(rx == msg);
    assert(abi.send(afd, msg.ptr, 1, 1) == 1);
    got = -1;
    foreach (nLoop; 0 .. 2000)
    {
        abi.pollEventsShard(0, ev.ptr, 8);
        got = abi.recv(cfd, rx.ptr, rx.length);
        if (got == 1)
            break;
        sleepMs(1);
    }
    assert(got == 1);

    // v8 slot 37 answers the client endpoint in family. The client
    // kept the wildcard bind, so its source is the stack address.
    ubyte[16] la6;
    int laPort = 0;
    assert(abi.localAddr6(cfd, la6.ptr, &laPort) == 0);
    assert(la6 == self6);
    assert(laPort != 0);
    assert(abi.localAddr6(999999, la6.ptr, &laPort) == -22);

    // A v6 runtime makes socketTcp dual-stack. The wildcard listener
    // answers the stack's v6 address, the dual-stack wildcard rule
    // that predates slot 37 (ticket ee381e295a pin).
    ubyte[16] wl6;
    int wlPort = 0;
    assert(abi.localAddr6(lfd, wl6.ptr, &wlPort) == 0);
    assert(wl6 == self6);
    assert(wlPort == 4321);

    // Refused: no listener owns the v6 port, the stack answers the
    // looped SYN with RST, and soError reports ECONNREFUSED (111).
    immutable int rfd = abi.socketTcp();
    assert(rfd >= 0);
    assert(abi.connect6(rfd, self6.ptr, 4399) == -115);
    int soerr = 0;
    foreach (nLoop; 0 .. 5000)
    {
        abi.pollEventsShard(0, ev.ptr, 8);
        soerr = abi.soError(rfd);
        if (soerr != 0)
            break;
        sleepMs(1);
    }
    if (soerr == 0)
        fprintf(stderr, "connect6 refused test: soError stayed 0\n");
    assert(soerr == 111); // ECONNREFUSED

    assert(abi.close(cfd) == 0);
    assert(abi.close(afd) == 0);
    assert(abi.close(rfd) == 0);
    assert(abi.close(lfd) == 0);
}

// Ticket ddc7bebc9c: the shard path serves many listeners per process.
// Loopback reaches the live tiers unprivileged here. Clients dial their
// own address, and the steered ephemeral picker keeps every flow on
// shard 0, so both handshakes, accepts, and echoes run inside the
// multi-shard runtime. The cross-shard replica leg (RSS lands a flow on
// queue s > 0 and shard s accepts from its own replica) needs real
// multi-queue traffic. make test-xdp-steer gates the live attach, and
// it SKIPs its live stage without root/CAP_BPF: that stage stays the
// documented live tier for replica-side accepts.
@("HostShardRuntime: two listeners on the shard path both accept and echo")
@trusted unittest
{
    netkraft_host_shutdown();
    scope (exit)
        netkraft_host_shutdown();

    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 4;
    cfg.spin_us = 10;

    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    assert(abi.shardCount() == 4);

    immutable int lfdA = abi.socketTcp();
    assert(lfdA >= 0);
    assert(abi.bind(lfdA, 0, 4310) == 0);
    assert(abi.listen(lfdA, 16) == 0);
    int[4] primaryReplicas;
    foreach (int s; 0 .. 4)
        primaryReplicas[s] = abi.shardListenFd(s);

    // The second listen answers 0, not -EBUSY, and does not move the
    // first listener's shard_listen_fd value on any shard.
    immutable int lfdB = abi.socketTcp();
    assert(lfdB >= 0);
    assert(abi.bind(lfdB, 0, 4311) == 0);
    assert(abi.listen(lfdB, 16) == 0);
    foreach (int s; 0 .. 4)
        assert(abi.shardListenFd(s) == primaryReplicas[s]);

    // Re-listen on either listener updates the backlog.
    assert(abi.listen(lfdA, 32) == 0);
    assert(abi.listen(lfdB, 32) == 0);

    static immutable ubyte[4] selfIp = [10, 88, 0, 2];
    immutable uint selfBe = ipv4ToBe(selfIp);
    int[16] ev;

    foreach (int t; 0 .. 2)
    {
        immutable int port = t == 0 ? 4310 : 4311;
        immutable int lfd = t == 0 ? lfdA : lfdB;
        ubyte[8] payload;
        payload[] = cast(ubyte)(t + 65);

        immutable int cfd = abi.socketTcp();
        assert(cfd >= 0);
        assert(abi.connect(cfd, selfBe, port) == -115); // -EINPROGRESS

        bool established = false;
        int afd = -1;
        foreach (nLoop; 0 .. 2000)
        {
            immutable int n = abi.pollEventsShard(0, ev.ptr, 8);
            assert(n >= 0);
            foreach (int k; 0 .. n)
            {
                immutable int fd = ev[k * 2];
                immutable int mask = ev[k * 2 + 1];
                if (fd == cfd && (mask & 2) != 0) // writable: connected
                    established = true;
                if (fd == lfd && (mask & 1) != 0 && afd < 0)
                    afd = abi.accept(lfd, null, null);
            }
            if (established && afd >= 0)
                break;
            sleepMs(1);
        }
        assert(established);
        assert(afd >= 0);

        assert(abi.send(cfd, payload.ptr, payload.length, 1) == 8);
        long got = -1;
        ubyte[8] rx;
        foreach (nLoop; 0 .. 2000)
        {
            abi.pollEventsShard(0, ev.ptr, 8);
            got = abi.recv(afd, rx.ptr, rx.length);
            if (got == 8)
                break;
            sleepMs(1);
        }
        assert(got == 8);
        assert(rx == payload);
        assert(abi.send(afd, payload.ptr, 1, 1) == 1);
        got = -1;
        foreach (nLoop; 0 .. 2000)
        {
            abi.pollEventsShard(0, ev.ptr, 8);
            got = abi.recv(cfd, rx.ptr, rx.length);
            if (got == 1)
                break;
            sleepMs(1);
        }
        assert(got == 1);
        assert(abi.close(cfd) == 0);
        assert(abi.close(afd) == 0);
    }

    assert(abi.close(lfdA) == 0);
    assert(abi.close(lfdB) == 0);
}

// Ticket 81b723273a: the preload shim pumps every registered shard.
// Loopback keeps a self-dial on the client socket's shard, so a public
// ABI client (always shard 0) cannot reach a secondary shard here. The
// test-only seam opens the client socket on shard 3 instead. The whole
// flow then lives on shard 3: handshake, replica backlog, wake events,
// and echo. The pump below loops all shards exactly like the fixed
// shim, and accept runs on the replica fd that poll_events_shard
// reports. netkraft_host_listen_replica is the export the shim uses to
// map each listener to its replicas.
@("HostShardRuntime: pump-all path surfaces a secondary-shard accept on shard 3")
@trusted unittest
{
    netkraft_host_shutdown();
    scope (exit)
        netkraft_host_shutdown();

    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 4;
    cfg.spin_us = 10;

    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    assert(abi.shardCount() == 4);

    immutable int lfdA = abi.socketTcp();
    assert(lfdA >= 0);
    assert(abi.bind(lfdA, 0, 4320) == 0);
    assert(abi.listen(lfdA, 16) == 0);
    immutable int lfdB = abi.socketTcp();
    assert(lfdB >= 0);
    assert(abi.bind(lfdB, 0, 4321) == 0);
    assert(abi.listen(lfdB, 16) == 0);

    // Replica lookup: every secondary shard owns exactly one LISTEN
    // replica per listener. The first listener's replica matches the
    // v5 shard_listen_fd slot; a later listener keeps its own replica.
    foreach (int s; 1 .. 4)
    {
        immutable int rA = netkraft_host_listen_replica(lfdA, s);
        assert(rA >= s * HostFfmOps.FD_STRIDE && rA < (s + 1) * HostFfmOps.FD_STRIDE);
        assert(abi.shardListenFd(s) == rA);
        immutable int rB = netkraft_host_listen_replica(lfdB, s);
        assert(rB >= s * HostFfmOps.FD_STRIDE && rB < (s + 1) * HostFfmOps.FD_STRIDE);
        assert(rB != rA);
        uint lip;
        int lport;
        assert(abi.localAddr(rB, &lip, &lport) == 0);
        assert(lport == 4321);
    }
    // Bad arguments answer -1 without touching state.
    assert(netkraft_host_listen_replica(lfdA, 0) == -1);
    assert(netkraft_host_listen_replica(lfdA, 4) == -1);
    assert(netkraft_host_listen_replica(lfdA, -1) == -1);
    assert(netkraft_host_listen_replica(999999, 1) == -1);
    immutable int cfdProbe = abi.socketTcp();
    assert(cfdProbe >= 0);
    assert(netkraft_host_listen_replica(cfdProbe, 1) == -1); // not a LISTEN

    // The client lives on shard 3, so its SYN completes the handshake
    // in the shard-3 replica of port 4320.
    static immutable ubyte[4] selfIp = [10, 88, 0, 2];
    immutable uint selfBe = ipv4ToBe(selfIp);
    immutable int replica3 = netkraft_host_listen_replica(lfdA, 3);
    assert(replica3 >= 3 * HostFfmOps.FD_STRIDE && replica3 < 4 * HostFfmOps.FD_STRIDE);

    immutable int cfd = netkraft_host_test_socket_on_shard(3);
    assert(cfd >= 3 * HostFfmOps.FD_STRIDE && cfd < 4 * HostFfmOps.FD_STRIDE);
    assert(abi.connect(cfd, selfBe, 4320) == -115); // -EINPROGRESS

    // Pump every shard, the way the fixed preload shim does. The client
    // reports writable and the shard-3 replica reports a queued accept.
    bool clientOk = false;
    bool replicaReady = false;
    int[16] ev;
    foreach (nLoop; 0 .. 5000)
    {
        foreach (int s; 0 .. 4)
        {
            immutable int n = abi.pollEventsShard(s, ev.ptr, 8);
            assert(n >= 0);
            foreach (int k; 0 .. n)
            {
                immutable int fd = ev[k * 2];
                immutable int mask = ev[k * 2 + 1];
                if (fd == cfd && (mask & 2) != 0)
                    clientOk = true;
                if (fd == replica3 && (mask & 1) != 0)
                    replicaReady = true;
            }
        }
        if (clientOk && replicaReady)
            break;
        sleepMs(1);
    }
    assert(clientOk);
    assert(replicaReady);

    immutable int afd = abi.accept(replica3, null, null);
    assert(afd >= 3 * HostFfmOps.FD_STRIDE && afd < 4 * HostFfmOps.FD_STRIDE);
    // No other shard holds a connection for port 4320: the flow stayed
    // on shard 3 from SYN to established.
    assert(abi.accept(lfdA, null, null) == -11);
    assert(abi.accept(netkraft_host_listen_replica(lfdA, 2), null, null) == -11);

    // The connection serves bytes inside the shard-3 session.
    ubyte[8] payload = [9, 8, 7, 6, 5, 4, 3, 2];
    assert(abi.send(cfd, payload.ptr, payload.length, 1) == 8);
    long got = -1;
    ubyte[8] rx;
    foreach (nLoop; 0 .. 5000)
    {
        foreach (int s; 0 .. 4)
            abi.pollEventsShard(s, ev.ptr, 8);
        got = abi.recv(afd, rx.ptr, rx.length);
        if (got == 8)
            break;
        sleepMs(1);
    }
    assert(got == 8);
    assert(rx == payload);
    assert(abi.send(afd, payload.ptr, 1, 1) == 1);
    got = -1;
    foreach (nLoop; 0 .. 5000)
    {
        foreach (int s; 0 .. 4)
            abi.pollEventsShard(s, ev.ptr, 8);
        got = abi.recv(cfd, rx.ptr, rx.length);
        if (got == 1)
            break;
        sleepMs(1);
    }
    assert(got == 1);

    // Audit ticket 06e3e8c9d8: a replica-accepted child reports the
    // same endpoints a primary-path child reports. Under the documented
    // ABI contract, a child of a wildcard listener keeps the wildcard
    // numeric with the listener port; the preload layer resolves it to
    // the stack address, pinned by the preload_test v6 mapped-endpoint
    // checks. An explicit-bind child must report the bound bytes
    // byte-exact through the replica path.
    uint aip;
    int aport;
    assert(abi.localAddr(afd, &aip, &aport) == 0);
    assert(aip == 0 && aport == 4320);
    uint clip;
    int cport;
    assert(abi.localAddr(cfd, &clip, &cport) == 0);
    assert(clip == 0 && cport != 0);

    // Listener with an explicit bind: its shard-3 replica must keep the
    // bound endpoint. A second flow accepts with peer out-parameters set.
    immutable int lfdC = abi.socketTcp();
    assert(lfdC >= 0);
    assert(abi.bind(lfdC, selfBe, 4322) == 0);
    assert(abi.listen(lfdC, 16) == 0);
    immutable int replica3C = netkraft_host_listen_replica(lfdC, 3);
    assert(replica3C >= 3 * HostFfmOps.FD_STRIDE && replica3C < 4 * HostFfmOps.FD_STRIDE);

    immutable int cfd2 = netkraft_host_test_socket_on_shard(3);
    assert(cfd2 >= 3 * HostFfmOps.FD_STRIDE && cfd2 < 4 * HostFfmOps.FD_STRIDE);
    assert(abi.connect(cfd2, selfBe, 4322) == -115); // -EINPROGRESS
    bool ready2 = false;
    foreach (nLoop; 0 .. 5000)
    {
        foreach (int s; 0 .. 4)
        {
            immutable int n = abi.pollEventsShard(s, ev.ptr, 8);
            assert(n >= 0);
            foreach (int k; 0 .. n)
            {
                immutable int fd = ev[k * 2];
                immutable int mask = ev[k * 2 + 1];
                if (fd == replica3C && (mask & 1) != 0)
                    ready2 = true;
            }
        }
        if (ready2)
            break;
        sleepMs(1);
    }
    assert(ready2);
    uint pip2;
    int pport2;
    immutable int afd2 = abi.accept(replica3C, &pip2, &pport2);
    assert(afd2 >= 3 * HostFfmOps.FD_STRIDE && afd2 < 4 * HostFfmOps.FD_STRIDE);
    uint clip2;
    int cport2;
    assert(abi.localAddr(cfd2, &clip2, &cport2) == 0);
    assert(pip2 == selfBe && pport2 == cport2 && cport2 != 0);
    assert(abi.localAddr(afd2, &aip, &aport) == 0);
    assert(aip == selfBe && aport == 4322);

    assert(abi.close(cfd2) == 0);
    assert(abi.close(afd2) == 0);
    assert(abi.close(lfdC) == 0);
    assert(abi.close(cfd) == 0);
    assert(abi.close(afd) == 0);
    assert(abi.close(cfdProbe) == 0);
    assert(abi.close(lfdA) == 0);
    assert(abi.close(lfdB) == 0);
}

@("RFC 7323 window scale: >80 KiB in flight with 256 KiB external rings")
@trusted unittest
{
    import core.stdc.stdlib : calloc, free;
    import netkraft.meta.config : SocketLimits;
    import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4Stack;
    import netkraft.net.tcp.endpoint : TcpEndpointT;
    import netkraft.net.tcp.options : RcvOptions, parseOptions;
    import netkraft.net.udp.endpoint : UdpEndpointT;
    import netkraft.net.wire.headers : ETH_HLEN, Ipv4Header, TcpHeader,
        parseIpv4Header, parseTcpHeader;
    import netkraft.net.wire.slice : PacketSlice;
    import netkraft.posix.socket : SocketError, SocketTableT, SocketType;

    enum SocketLimits ExtLim = SocketLimits(4, 4, 4, 65536, 65536, 4, true);
    enum size_t RING_BYTES = 256 * 1024;
    enum size_t ARENA_BYTES = ExtLim.maxTcp * RING_BYTES;

    static struct Peer
    {
        Ipv4Stack ip;
        UdpEndpointT!ExtLim udp;
        TcpEndpointT!ExtLim tcp;
        SocketTableT!ExtLim tbl;
        ubyte* txMem;
        ubyte* rxMem;
    }

    auto a = cast(Peer*) calloc(1, Peer.sizeof);
    auto b = cast(Peer*) calloc(1, Peer.sizeof);
    assert(a !is null && b !is null);
    scope (exit)
    {
        if (a.txMem !is null)
            free(a.txMem);
        if (a.rxMem !is null)
            free(a.rxMem);
        if (b.txMem !is null)
            free(b.txMem);
        if (b.rxMem !is null)
            free(b.rxMem);
        free(a);
        free(b);
    }

    a.txMem = cast(ubyte*) calloc(1, ARENA_BYTES);
    a.rxMem = cast(ubyte*) calloc(1, ARENA_BYTES);
    b.txMem = cast(ubyte*) calloc(1, ARENA_BYTES);
    b.rxMem = cast(ubyte*) calloc(1, ARENA_BYTES);
    assert(a.txMem !is null && a.rxMem !is null && b.txMem !is null && b.rxMem !is null);

    static immutable ubyte[4] ipA = [10, 0, 0, 1];
    static immutable ubyte[4] ipB = [10, 0, 0, 2];
    static immutable ubyte[4] mask = [255, 255, 255, 0];
    static immutable ubyte[6] macA = [0x02, 0, 0, 0, 0, 1];
    static immutable ubyte[6] macB = [0x02, 0, 0, 0, 0, 2];

    Ipv4Config cfgA, cfgB;
    cfgA.localIp = ipA;
    cfgA.netmask = mask;
    cfgA.localMac = macA;
    cfgB.localIp = ipB;
    cfgB.netmask = mask;
    cfgB.localMac = macB;
    assert(a.ip.init(cfgA) && b.ip.init(cfgB));
    a.ip.arp.update(ipB, macB, 0);
    b.ip.arp.update(ipA, macA, 0);

    assert(a.tbl.link(&a.ip, &a.udp, &a.tcp));
    assert(b.tbl.link(&b.ip, &b.udp, &b.tcp));
    assert(a.tbl.attachRingArenas(a.txMem[0 .. ARENA_BYTES], a.rxMem[0 .. ARENA_BYTES], RING_BYTES));
    assert(b.tbl.attachRingArenas(b.txMem[0 .. ARENA_BYTES], b.rxMem[0 .. ARENA_BYTES], RING_BYTES));
    assert(a.tbl.effectiveRingBytes() == RING_BYTES);

    immutable int lfd = b.tbl.socket(SocketType.stream);
    assert(lfd >= 0);
    assert(b.tbl.bind(lfd, ipB, 4000) == SocketError.ok);
    assert(b.tbl.listen(lfd, 4) == SocketError.ok);

    immutable int cfd = a.tbl.socket(SocketType.stream);
    assert(cfd >= 0);

    ubyte[2048] f1, f2;
    size_t l1 = 0, l2 = 0;
    ulong t = 10;

    // 1. Client SYN must carry WSCALE option (shift 3 for 256 KiB rings).
    assert(a.tbl.connect(cfd, ipB, 4000, t, f1[], l1) == SocketError.wouldBlock);
    assert(l1 > ETH_HLEN + 20);
    {
        auto ps = PacketSlice(f1[ETH_HLEN .. l1]);
        Ipv4Header iph;
        TcpHeader th;
        assert(parseIpv4Header(ps, iph) && parseTcpHeader(ps, th));
        immutable size_t optStart = ETH_HLEN + iph.headerLength() + 20;
        immutable size_t optEnd = ETH_HLEN + iph.headerLength() + th.headerLength();
        RcvOptions opts;
        assert(parseOptions(f1[optStart .. optEnd], opts));
        assert(opts.hasWs && opts.ws == 3);
    }

    // 2. Server replies with SYN-ACK carrying WSCALE option.
    l2 = b.tbl.ingest(f1[0 .. l1], t, f2[]);
    assert(l2 > ETH_HLEN + 20);
    {
        auto ps = PacketSlice(f2[ETH_HLEN .. l2]);
        Ipv4Header iph;
        TcpHeader th;
        assert(parseIpv4Header(ps, iph) && parseTcpHeader(ps, th));
        immutable size_t optStart = ETH_HLEN + iph.headerLength() + 20;
        immutable size_t optEnd = ETH_HLEN + iph.headerLength() + th.headerLength();
        RcvOptions opts;
        assert(parseOptions(f2[optStart .. optEnd], opts));
        assert(opts.hasWs && opts.ws == 3);
    }

    // 3. Client finishes 3-way handshake.
    l1 = a.tbl.ingest(f2[0 .. l2], t, f1[]);
    assert(l1 > 0);
    b.tbl.ingest(f1[0 .. l1], t, f2[]);

    int afd;
    ubyte[4] peerIp;
    ushort peerPort;
    assert(b.tbl.accept(lfd, afd, peerIp, peerPort) == SocketError.ok);

    // 4. Send 96 KiB (> 64 KiB) without server recv() and verify zero stall.
    ubyte[96 * 1024] payload;
    foreach (i; 0 .. payload.length)
        payload[i] = cast(ubyte)(i & 0xFF);
    size_t sentTotal = 0;
    while (sentTotal < payload.length)
    {
        size_t wr = 0;
        l1 = 0;
        immutable size_t chunk = (payload.length - sentTotal) > 4096 ? 4096 : (
                payload.length - sentTotal);
        auto err = a.tbl.send(cfd, payload[sentTotal .. sentTotal + chunk], t, f1[], wr, l1);
        assert(err == SocketError.ok && wr > 0);
        sentTotal += wr;
        while (l1 > 0)
        {
            l2 = b.tbl.ingest(f1[0 .. l1], t, f2[]);
            l1 = l2 > 0 ? a.tbl.ingest(f2[0 .. l2], t, f1[]) : 0;
        }
        // Pump any remaining queued segments.
        foreach (_; 0 .. 16)
        {
            t += 1;
            l1 = 0;
            a.tbl.tickTimers(t, f1[], l1);
            if (l1 == 0)
                break;
            while (l1 > 0)
            {
                l2 = b.tbl.ingest(f1[0 .. l1], t, f2[]);
                l1 = l2 > 0 ? a.tbl.ingest(f2[0 .. l2], t, f1[]) : 0;
            }
        }
    }
    // Final pump so all delayed-ACK-gated segments drain into server RX.
    foreach (_; 0 .. 32)
    {
        t += 200;
        l1 = 0;
        l2 = 0;
        b.tbl.tickTimers(t, f2[], l2);
        if (l2 > 0)
        {
            l1 = a.tbl.ingest(f2[0 .. l2], t, f1[]);
            while (l1 > 0)
            {
                l2 = b.tbl.ingest(f1[0 .. l1], t, f2[]);
                l1 = l2 > 0 ? a.tbl.ingest(f2[0 .. l2], t, f1[]) : 0;
            }
            continue;
        }
        a.tbl.tickTimers(t, f1[], l1);
        if (l1 == 0)
            break;
        while (l1 > 0)
        {
            l2 = b.tbl.ingest(f1[0 .. l1], t, f2[]);
            l1 = l2 > 0 ? a.tbl.ingest(f2[0 .. l2], t, f1[]) : 0;
        }
    }

    // Drain server RX without stalling and confirm all 96 KiB arrived intact.
    ubyte[4096] rxBuf;
    size_t gotTotal = 0;
    foreach (_; 0 .. 128)
    {
        size_t n = 0;
        auto err = b.tbl.recv(afd, rxBuf[], n);
        if (err == SocketError.ok && n > 0)
            gotTotal += n;
        else
            break;
    }
    assert(gotTotal == payload.length);
}

@("NdpPropagationBus: propagates learned IPv6 neighbor across 4 shards")
@trusted unittest
{
    import netkraft.net.ipv6.ndp : NdpCache;
    import netkraft.posix.shard : NdpPropagationBus;

    NdpPropagationBus bus;
    bus.init(4);

    static immutable ubyte[16] peerIp6 = [
        0xFD, 0x00, 0x00, 0x93, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01
    ];
    static immutable ubyte[6] peerMac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];

    bus.publishFrom(0, peerIp6, peerMac, 100);

    NdpCache[4] caches;
    assert(bus.drainTo(0, caches[0]) == 0);
    foreach (ushort s; 1 .. 4)
    {
        assert(bus.drainTo(s, caches[s]) == 1);
        assert(caches[s].hasEntry(peerIp6));
        immutable ptrdiff_t slot = caches[s].findSlot(peerIp6);
        assert(slot >= 0 && caches[s].entries[slot].mac == peerMac);
    }
    // Second drain is empty.
    assert(bus.drainTo(1, caches[1]) == 0);
}

@("SocketShardT: dual-stack IPv6 passive neighbor learning and TCP echo")
@trusted unittest
{
    import core.stdc.stdlib : calloc, free;
    import netkraft.meta.config : TestLimits;
    import netkraft.net.ipv4.dispatch : Ipv4Config;
    import netkraft.net.ipv6.dispatch : Ipv6Config;
    import netkraft.posix.shard : SocketShardT;
    import netkraft.posix.socket : SocketError, SocketType;

    auto srv = cast(SocketShardT!TestLimits*) calloc(1, SocketShardT!TestLimits.sizeof);
    auto cli = cast(SocketShardT!TestLimits*) calloc(1, SocketShardT!TestLimits.sizeof);
    assert(srv !is null && cli !is null);
    scope (exit)
    {
        free(srv);
        free(cli);
    }

    static immutable ubyte[4] ip4S = [10, 93, 0, 2];
    static immutable ubyte[4] ip4C = [10, 93, 0, 1];
    static immutable ubyte[4] mask4 = [255, 255, 255, 0];
    static immutable ubyte[16] ip6S = [
        0xFD, 0, 0, 0x93, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
    ];
    static immutable ubyte[16] ip6C = [
        0xFD, 0, 0, 0x93, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    ];
    static immutable ubyte[6] macS = [0x02, 0, 0, 0, 0, 0x02];
    static immutable ubyte[6] macC = [0x02, 0, 0, 0, 0, 0x01];

    Ipv4Config c4S = {localIp: ip4S, netmask: mask4, localMac: macS};
    Ipv4Config c4C = {localIp: ip4C, netmask: mask4, localMac: macC};
    Ipv6Config c6S = {
        localIp: ip6S, prefixLen: 64, localMac: macS, skipDad: true
    };
    Ipv6Config c6C = {
        localIp: ip6C, prefixLen: 64, localMac: macC, skipDad: true
    };

    assert((*srv).init(0, 1, c4S) && (*cli).init(0, 1, c4C));
    assert(srv.initV6(c6S) && cli.initV6(c6C));
    // Server starts with empty NDP cache (must learn client MAC passively from SYN!).
    assert(!srv.stack6.ndp.hasEntry(ip6C));

    immutable int lfd = srv.table.socketV6(SocketType.stream);
    assert(lfd >= 0);
    ubyte[16] any6;
    assert(srv.table.bindV6(lfd, any6, 3000) == SocketError.ok);
    assert(srv.table.listen(lfd, 4) == SocketError.ok);

    // Craft a minimal IPv6 TCP SYN frame from client to server port 3000.
    import netkraft.net.wire.checksum : tcpv6Checksum;
    import netkraft.net.wire.endian : writeU16BE;
    import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IPV6, EthHeader, IPPROTO_TCP,
        TCP_HLEN_MIN, TCP_SYN, TcpHeader, writeEthHeader, writeTcpHeader;
    import netkraft.net.wire.ipv6 : IPV6_HLEN, Ipv6Header, writeIpv6Header;
    import netkraft.net.wire.slice : MutPacketSlice;

    ubyte[ETH_HLEN + IPV6_HLEN + TCP_HLEN_MIN] synFrame;
    auto m = MutPacketSlice(synFrame[]);
    EthHeader eh;
    eh.dstMac = macS;
    eh.srcMac = macC;
    eh.etherType = ETH_P_IPV6;
    Ipv6Header ih;
    ih.setVerTcFlow(6, 0, 0);
    ih.payloadLength = TCP_HLEN_MIN;
    ih.nextHeader = IPPROTO_TCP;
    ih.hopLimit = 64;
    ih.srcAddr = ip6C;
    ih.dstAddr = ip6S;
    TcpHeader th;
    th.srcPort(50000);
    th.dstPort(3000);
    th.seqNum(1000);
    th.ackNum(0);
    th.setDataOffset(5);
    th.flags = TCP_SYN;
    th.window(16384);
    assert(writeEthHeader(m, eh) && writeIpv6Header(m, ih) && writeTcpHeader(m, th));
    writeU16BE(synFrame[ETH_HLEN + IPV6_HLEN + 16 .. ETH_HLEN + IPV6_HLEN + 18],
            tcpv6Checksum(ip6C, ip6S, synFrame[ETH_HLEN + IPV6_HLEN .. $]));

    ubyte[2048] reply;
    immutable size_t rlen = srv.ingest(synFrame[], 10, reply[]);
    // Passive neighbor learning must populate macC and emit SYN-ACK immediately.
    assert(srv.stack6.ndp.hasEntry(ip6C));
    assert(rlen >= ETH_HLEN + IPV6_HLEN + TCP_HLEN_MIN);
}

@("HostShardRuntime: NK_HOST_FLAG_ENABLE_IPV6 dual-stack 4-shard fan-out")
@trusted unittest
{
    import netkraft.plat.host.shard_runtime : NK_HOST_FLAG_ENABLE_IPV6;

    netkraft_host_shutdown();
    scope (exit)
        netkraft_host_shutdown();

    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 4;
    cfg.spin_us = 10;
    cfg.flags = NK_HOST_FLAG_ENABLE_IPV6;

    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    assert(abi.shardCount() == 4);

    immutable int lfd = abi.socketTcp();
    assert(lfd >= 0);
    assert(abi.bind(lfd, 0, 3000) == 0);
    assert(abi.listen(lfd, 64) == 0);
    foreach (int s; 0 .. 4)
        assert(abi.shardListenFd(s) >= 0);
    assert(netkraft_host_shutdown() == 0);
}

@("HostShardRuntime: NETKRAFT_PCAP writes valid libpcap header and closes cleanly")
@trusted unittest
{
    import core.sys.posix.fcntl : O_RDONLY, open;
    import core.sys.posix.unistd : close, read, unlink;

    static immutable string P = "/tmp/nk_host_rt_pcap_test.pcap";
    netkraft_host_shutdown();
    setenv("NETKRAFT_PCAP", P.ptr, 1);
    scope (exit)
    {
        netkraft_host_shutdown();
        unsetenv("NETKRAFT_PCAP");
        unlink(P.ptr);
    }

    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 1;
    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    assert(netkraft_host_shutdown() == 0);

    immutable int fd = open(P.ptr, O_RDONLY);
    assert(fd >= 0);
    scope (exit)
        close(fd);
    ubyte[24] hdr;
    assert(read(fd, hdr.ptr, 24) == 24);
    assert(hdr[0] == 0xD4 && hdr[1] == 0xC3 && hdr[2] == 0xB2 && hdr[3] == 0xA1);
    assert(hdr[20] == 1 && hdr[21] == 0 && hdr[22] == 0 && hdr[23] == 0);
}

@("HostShardRuntime: FFM v5 connect budget reports ETIMEDOUT through soError")
@trusted unittest
{
    // Ticket f77768f0d1: the establishment timeout path needs a direct
    // pin. The pinned model default of tt_conn_est is 75 s, so the test
    // shortens it with the NETKRAFT_CONNECT_TIMEOUT_MS budget from
    // ticket d54f7295cf. The path under test stays the real one: the
    // timer expires in the shard clock and dropTimedOut latches the
    // sticky timeout that the ABI soError slot reports.
    netkraft_host_shutdown();
    setenv("NETKRAFT_CONNECT_TIMEOUT_MS", "300", 1);
    scope (exit)
    {
        netkraft_host_shutdown();
        unsetenv("NETKRAFT_CONNECT_TIMEOUT_MS");
    }

    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 1;
    cfg.spin_us = 10;
    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    assert(abi.soError !is null);

    // One address in the stack's own /24 whose ARP nobody answers.
    // Nobody can answer the handshake, so only the timer can end it.
    static immutable ubyte[4] deadIp = [10, 88, 0, 237];
    immutable int cfd = abi.socketTcp();
    assert(cfd >= 0);
    assert(abi.connect(cfd, ipv4ToBe(deadIp), 7) == -115); // -EINPROGRESS
    assert(abi.soError(cfd) == 0);

    int[16] ev;
    long soerr = 0;
    immutable ulong t0Ns = monotonicNs();
    foreach (_; 0 .. 5000)
    {
        abi.pollEventsShard(0, ev.ptr, 8);
        soerr = abi.soError(cfd);
        if (soerr != 0)
            break;
        sleepMs(1);
    }
    immutable ulong spentMs = (monotonicNs() - t0Ns) / 1_000_000UL;
    assert(soerr == 110); // ETIMEDOUT, mapped by the ABI error table
    // The budget ended the dial. A miss on the knob waits the full
    // 75000 ms default, which the loop cap cannot reach.
    assert(spentMs >= 250 && spentMs <= 5000);
    assert(abi.ready(cfd) & 4); // ERROR set
    assert(abi.ready(cfd) & 1); // readable: drain the error
    assert(abi.close(cfd) == 0);
}

@("HostShardRuntime: set_sockopt accepts TCP_FASTOPEN and v9 connect_fastopen works")
@trusted unittest
{
    // Ticket 2fea09befc armed server TCP_FASTOPEN on set_sockopt.
    // Ticket b11a904f5e adds NK_TCP_FASTOPEN_CONNECT (30) and v9 slot 38
    // connect_fastopen (328 bytes total).
    netkraft_host_shutdown();
    scope (exit)
        netkraft_host_shutdown();

    static assert(FfmAbiTable.sizeof == 328);
    NetkraftHostConfig cfg;
    cfg.struct_size = cast(uint) NetkraftHostConfig.sizeof;
    cfg.backend = NK_HOST_BACKEND_LOOPBACK;
    cfg.queues = 1;
    cfg.spin_us = 10;

    const(FfmAbiTable)* abi = netkraft_host_init(&cfg);
    assert(abi !is null);
    assert(abi.version_ == NK_FFM_VERSION_9);
    assert(abi.connectFastOpen !is null);

    immutable int lfd = abi.socketTcp();
    assert(lfd >= 0);
    assert(abi.bind(lfd, 0, 4231) == 0);
    assert(abi.listen(lfd, 8) == 0);

    int backlog = 3;
    // NK_IPPROTO_TCP=6, NK_TCP_FASTOPEN=23.
    assert(abi.setSockopt(lfd, 6, 23, &backlog, backlog.sizeof) == 0);
    backlog = 0; // Linux clears the option with 0
    assert(abi.setSockopt(lfd, 6, 23, &backlog, backlog.sizeof) == 0);
    backlog = 3;
    assert(abi.setSockopt(lfd, 6, 23, null, backlog.sizeof) == -22); // -EINVAL
    assert(abi.setSockopt(lfd, 6, 23, &backlog, 3) == -22); // short value
    backlog = -1;
    assert(abi.setSockopt(lfd, 6, 23, &backlog, backlog.sizeof) == -22);
    // Unknown pairs keep the honest -ENOPROTOOPT answer.
    backlog = 1;
    assert(abi.setSockopt(lfd, 6, 1, &backlog, backlog.sizeof) == -92); // TCP_NODELAY
    assert(abi.setSockopt(lfd, 1, 23, &backlog, backlog.sizeof) == -92); // wrong level
    assert(abi.setSockopt(999999, 6, 23, &backlog, backlog.sizeof) == -22); // bad fd
    backlog = 1;
    assert(abi.setSockopt(lfd, 1, 2, &backlog, backlog.sizeof) == 0); // still REUSEADDR

    // Re-arm TFO on listener and verify two-connection client TFO round-trip.
    backlog = 4;
    assert(abi.setSockopt(lfd, 6, 23, &backlog, backlog.sizeof) == 0);
    static immutable ubyte[4] selfIp = [10, 88, 0, 2];
    static immutable ubyte[5] earlyMsg = ['h', 'e', 'l', 'l', 'o'];
    int[16] ev;

    // Connection 1: cookie miss -> -EINPROGRESS (-115), earns cookie in SYN,ACK.
    immutable int c1 = abi.socketTcp();
    assert(c1 >= 0);
    int one = 1;
    assert(abi.setSockopt(c1, 6, 30, &one, one.sizeof) == 0);
    assert(abi.connectFastOpen(c1, selfIp.ptr, 0, 4231, earlyMsg.ptr, earlyMsg.length) == -115);
    bool c1Est = false;
    int a1 = -1;
    foreach (_; 0 .. 2000)
    {
        immutable int n = abi.pollEventsShard(0, ev.ptr, 8);
        foreach (int k; 0 .. n)
        {
            if (ev[k * 2] == c1 && (ev[k * 2 + 1] & 2) != 0)
                c1Est = true;
            if (ev[k * 2] == lfd && (ev[k * 2 + 1] & 1) != 0 && a1 < 0)
                a1 = abi.accept(lfd, null, null);
        }
        if (c1Est && a1 >= 0)
            break;
        sleepMs(1);
    }
    assert(c1Est && a1 >= 0);
    assert(abi.close(c1) == 0);
    assert(abi.close(a1) == 0);

    // Connection 2: cookie hit -> returns earlyMsg.length (>= 0), server reads early data.
    immutable int c2 = abi.socketTcp();
    assert(c2 >= 0);
    assert(abi.connectFastOpen(c2, selfIp.ptr, 0, 4231, earlyMsg.ptr, earlyMsg.length) == 5);
    int a2 = -1;
    ubyte[16] rx;
    long got = -1;
    foreach (_; 0 .. 2000)
    {
        immutable int n = abi.pollEventsShard(0, ev.ptr, 8);
        foreach (int k; 0 .. n)
        {
            if (ev[k * 2] == lfd && (ev[k * 2 + 1] & 1) != 0 && a2 < 0)
                a2 = abi.accept(lfd, null, null);
        }
        if (a2 >= 0)
        {
            got = abi.recv(a2, rx.ptr, rx.length);
            if (got == 5)
                break;
        }
        sleepMs(1);
    }
    assert(a2 >= 0 && got == 5 && rx[0 .. 5] == earlyMsg[]);

    // Argument validation for v9 slot 38.
    assert(abi.connectFastOpen(999999, selfIp.ptr, 0, 4231, null, 0) == -22);
    assert(abi.connectFastOpen(c2, null, 0, 4231, null, 0) == -22);
    assert(abi.connectFastOpen(c2, selfIp.ptr, 0, 70000, null, 0) == -22);
    assert(abi.connectFastOpen(c2, selfIp.ptr, 0, 4231, null, 5) == -14);

    assert(abi.close(c2) == 0);
    assert(abi.close(a2) == 0);
    assert(abi.close(lfd) == 0);
}
