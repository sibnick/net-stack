/// Direct FFM ABI layout and socket lifecycle regression tests.
module netkraft.ffm_abi;

import core.stdc.stdlib : free, malloc;
import core.stdc.string : memset;
import netkraft.ffm.abi : beToIpv4, FfmAbiTable, FfmShardOpsT, ipv4ToBe,
    mapFfmSocketError, NK_FFM_MAGIC, NK_FFM_READY_ERROR,
    NK_FFM_READY_READABLE,
    NK_FFM_READY_WRITABLE, NK_FFM_V1_SIZE, NK_FFM_V2_SIZE, NK_FFM_V3_SIZE,
    NK_FFM_V4_SIZE, NK_FFM_V5_SIZE, NK_FFM_V6_SIZE,
    NK_FFM_V7_SIZE, NK_FFM_V8_SIZE, NK_FFM_V9_SIZE, NK_FFM_VERSION_2,
    NK_FFM_VERSION_3, NK_FFM_VERSION_4, NK_FFM_VERSION_5,
    NK_FFM_VERSION_6, NK_FFM_VERSION_7, NK_FFM_VERSION_8, NK_FFM_VERSION_9,
    NK_FFM_VERSION, FfmUdpMeta;
import netkraft.meta.config : TestLimits;
import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.net.wire.checksum : internetChecksum, tcpChecksum;
import netkraft.net.wire.endian : writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPPROTO_TCP, IPV4_HLEN_MIN,
    Ipv4Header, TCP_ACK, TCP_HLEN_MIN, TCP_PSH, TCP_RST, TCP_SYN, TcpHeader,
    parseTcpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;
import netkraft.posix.shard : SocketShardT;
import netkraft.posix.socket : SocketError;

@safe @nogc nothrow
{
    private static immutable ubyte[4] GUEST_IP = [10, 77, 0, 2];
    private static immutable ubyte[4] PEER_IP = [10, 77, 0, 1];
    private static immutable ubyte[4] NETMASK = [255, 255, 255, 0];
    private static immutable ubyte[6] GUEST_MAC = [
        0x52, 0x54, 0x00, 0x12, 0x34, 0x56
    ];
    private static immutable ubyte[6] PEER_MAC = [
        0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc
    ];

    private struct MockTxQueue
    {
        ubyte[2048][8] frames;
        size_t[8] lens;
        size_t stagedCount;
        size_t flushedCount;

        ushort queueId() const pure @safe @nogc nothrow
        {
            return 0;
        }

        size_t txPending() const pure @safe @nogc nothrow
        {
            return stagedCount - flushedCount;
        }

        bool stageTxBatched(const(ubyte)[] pkt, const bool csumSeed = false) @trusted @nogc nothrow
        {
            if (stagedCount >= frames.length || pkt.length > frames[0].length)
                return false;
            frames[stagedCount][0 .. pkt.length] = pkt[];
            lens[stagedCount] = pkt.length;
            stagedCount++;
            return true;
        }

        size_t flushAllTx() @safe @nogc nothrow
        {
            immutable size_t n = stagedCount - flushedCount;
            flushedCount = stagedCount;
            return n;
        }
    }

    private size_t buildTcpFrame(const ref ubyte[6] dstMac,
            const ref ubyte[6] srcMac, const ref ubyte[4] srcIp, const ref ubyte[4] dstIp,
            ushort srcPort, ushort dstPort, uint seq, uint ack, ubyte flags,
            ushort window, const(ubyte)[] payload, ubyte[] frame) pure
    {
        immutable size_t tcpLen = TCP_HLEN_MIN + payload.length;
        immutable size_t totalLen = IPV4_HLEN_MIN + tcpLen;
        immutable size_t frameLen = ETH_HLEN + totalLen;
        if (frame.length < frameLen)
            return 0;

        EthHeader eth;
        eth.dstMac = dstMac;
        eth.srcMac = srcMac;
        eth.etherType(ETH_P_IP);

        Ipv4Header ip;
        ip.setVersionIhl(4, 5);
        ip.totalLength(cast(ushort) totalLen);
        ip.ttl = 64;
        ip.protocol = IPPROTO_TCP;
        ip.srcAddr = srcIp;
        ip.dstAddr = dstIp;

        TcpHeader th;
        th.srcPort(srcPort);
        th.dstPort(dstPort);
        th.seqNum(seq);
        th.ackNum(ack);
        th.setDataOffset(5);
        th.flags = flags;
        th.window(window);
        th.checksum(0);
        th.urgentPtr(0);

        auto fs = MutPacketSlice(frame[0 .. frameLen]);
        if (!writeEthHeader(fs, eth) || !writeIpv4Header(fs, ip))
            return 0;
        immutable size_t tcpOff = ETH_HLEN + IPV4_HLEN_MIN;
        auto ts = MutPacketSlice(frame[tcpOff .. tcpOff + tcpLen]);
        if (!writeTcpHeader(ts, th) || !ts.writeBytes(payload))
            return 0;
        writeU16BE(frame[tcpOff + 16 .. tcpOff + 18], tcpChecksum(srcIp, dstIp,
                frame[tcpOff .. tcpOff + tcpLen]));
        writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12],
                internetChecksum(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));
        return frameLen;
    }

    @("FFM ABI: binary table layout and error mapping")
    unittest
    {
        static assert(NK_FFM_MAGIC == 0x4E4B46464D303031UL);
        static assert(NK_FFM_VERSION_2 == 2u);
        static assert(NK_FFM_VERSION_3 == 3u);
        static assert(NK_FFM_VERSION_4 == 4u);
        static assert(NK_FFM_VERSION_5 == 5u);
        static assert(NK_FFM_VERSION_6 == 6u);
        static assert(NK_FFM_VERSION_7 == 7u);

        static assert(NK_FFM_V1_SIZE == 144);
        static assert(NK_FFM_V2_SIZE == 176);
        static assert(NK_FFM_V3_SIZE == 192);
        static assert(NK_FFM_V4_SIZE == 208);
        static assert(NK_FFM_V5_SIZE == 240);
        static assert(NK_FFM_V6_SIZE == 248);
        static assert(NK_FFM_V7_SIZE == 304);
        static assert(NK_FFM_VERSION == NK_FFM_VERSION_9);
        static assert(NK_FFM_V8_SIZE == 320);
        static assert(NK_FFM_V9_SIZE == 328);
        static assert(FfmAbiTable.sizeof == 328);
        static assert(FfmUdpMeta.sizeof == 48);
        static assert(NK_FFM_READY_READABLE == 1);
        static assert(NK_FFM_READY_WRITABLE == 2);
        static assert(NK_FFM_READY_ERROR == 4);

        assert(mapFfmSocketError(SocketError.ok) == 0);
        assert(mapFfmSocketError(SocketError.wouldBlock) == -11);
        assert(mapFfmSocketError(SocketError.closed) == -32);
        assert(mapFfmSocketError(SocketError.connRefused) == -111);
        assert(mapFfmSocketError(SocketError.timeout) == -110);
        assert(mapFfmSocketError(SocketError.invalid) == -22);
        assert(mapFfmSocketError(SocketError.full) == -12);
        assert(mapFfmSocketError(SocketError.messageTooBig) == -90);

        immutable uint be = ipv4ToBe(GUEST_IP);
        assert(be == 0x0A4D0002u);
        assert(beToIpv4(be) == GUEST_IP);
    }

    @("FFM ABI: FfmShardOpsT full TCP listen, accept, recv, send, close")
    @trusted unittest
    {
        alias Ops = FfmShardOpsT!TestLimits;
        auto sh = cast(SocketShardT!TestLimits*) malloc(SocketShardT!TestLimits.sizeof);
        assert(sh !is null);
        scope (exit)
            free(sh);
        memset(sh, 0, SocketShardT!TestLimits.sizeof);

        Ipv4Config cfg;
        cfg.localIp = GUEST_IP;
        cfg.netmask = NETMASK;
        cfg.gateway = PEER_IP;
        cfg.localMac = GUEST_MAC;
        assert((*sh).init(0, 1, cfg));
        sh.stack.arp.update(PEER_IP, PEER_MAC, 1);

        MockTxQueue q;

        immutable int lfd = Ops.socketTcp(*sh);
        assert(lfd >= 0);
        assert(Ops.bind(*sh, lfd, ipv4ToBe(GUEST_IP), 3000) == 0);
        assert(Ops.listen(*sh, lfd, 4) == 0);

        // 3-way handshake
        ubyte[256] wire;
        size_t n = buildTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 40001,
                3000, 1000, 0, TCP_SYN, 4096, null, wire[]);
        assert(n > 0);
        size_t txLen = sh.ingest(wire[0 .. n], 10, sh.txBuf[]);
        assert(txLen > 0);
        assert(sh.stageTxOrHold(q, txLen));
        assert(q.stagedCount == 1);

        PacketSlice ps = PacketSlice(q.frames[0][ETH_HLEN + IPV4_HLEN_MIN .. q.lens[0]]);
        TcpHeader synAck;
        assert(parseTcpHeader(ps, synAck) && synAck.isSyn() && synAck.isAck());
        immutable uint srvIsn = synAck.seqNum();

        n = buildTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 40001, 3000,
                1001, srvIsn + 1, TCP_ACK, 4096, null, wire[]);
        assert(n > 0);
        sh.ingest(wire[0 .. n], 11, sh.txBuf[]);

        // Wake event must report listener readable.
        int[16] pairs;
        immutable int evCount = Ops.drainWakeEvents(*sh, pairs.ptr, 8);
        assert(evCount >= 1);
        bool sawListen = false;
        for (int i = 0; i < evCount; i++)
        {
            if (pairs[i * 2] == lfd && (pairs[i * 2 + 1] & NK_FFM_READY_READABLE) != 0)
                sawListen = true;
        }
        assert(sawListen);

        uint peerIpBe = 0;
        int peerPort = 0;
        immutable int cfd = Ops.accept(*sh, lfd, &peerIpBe, &peerPort);
        assert(cfd >= 0);
        assert(peerIpBe == ipv4ToBe(PEER_IP));
        assert(peerPort == 40001);

        // Deliver payload and read via Ops.recv. pendingBytes reports
        // the exact queued count before and after the read (v6).
        static immutable ubyte[4] req = ['P', 'I', 'N', 'G'];
        n = buildTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 40001, 3000,
                1001, srvIsn + 1, cast(ubyte)(TCP_ACK | TCP_PSH), 4096, req[], wire[]);
        assert(n > 0);
        txLen = sh.ingest(wire[0 .. n], 12, sh.txBuf[]);
        if (txLen > 0)
            sh.stageTxOrHold(q, txLen);

        assert(Ops.pendingBytes(*sh, cfd) == 4);
        assert(Ops.pendingBytes(*sh, 999999) == -22);

        ubyte[16] rxBuf;
        immutable long got = Ops.recv(*sh, cfd, rxBuf.ptr, rxBuf.length);
        assert(got == 4);
        assert(rxBuf[0 .. 4] == req[]);
        assert(Ops.pendingBytes(*sh, cfd) == 0);

        // Reply via Ops.send and close via Ops.close.
        static immutable ubyte[4] rsp = ['P', 'O', 'N', 'G'];
        immutable long sent = Ops.send(*sh, q, cfd, rsp.ptr, rsp.length, 13, 1);
        assert(sent == 4);
        assert(q.flushedCount >= 2);

        assert(Ops.close(*sh, q, cfd, 14) == 0);
        assert(sh.stats.txFrames == q.stagedCount);
        assert(sh.stats.txFrames >= 3);
    }

    @("FFM ABI: FfmShardOpsT.shutdownWr emits FIN, blocks send, keeps recv open")
    @trusted unittest
    {
        alias Ops = FfmShardOpsT!TestLimits;
        auto sh = cast(SocketShardT!TestLimits*) malloc(SocketShardT!TestLimits.sizeof);
        assert(sh !is null);
        scope (exit)
            free(sh);
        memset(sh, 0, SocketShardT!TestLimits.sizeof);

        Ipv4Config cfg;
        cfg.localIp = GUEST_IP;
        cfg.netmask = NETMASK;
        cfg.gateway = PEER_IP;
        cfg.localMac = GUEST_MAC;
        assert((*sh).init(0, 1, cfg));
        sh.stack.arp.update(PEER_IP, PEER_MAC, 1);

        MockTxQueue q;
        immutable int lfd = Ops.socketTcp(*sh);
        assert(lfd >= 0);
        assert(Ops.bind(*sh, lfd, ipv4ToBe(GUEST_IP), 3001) == 0);
        assert(Ops.listen(*sh, lfd, 4) == 0);

        ubyte[256] wire;
        size_t n = buildTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 40002,
                3001, 2000, 0, TCP_SYN, 4096, null, wire[]);
        assert(n > 0);
        size_t txLen = sh.ingest(wire[0 .. n], 10, sh.txBuf[]);
        assert(txLen > 0 && sh.stageTxOrHold(q, txLen));
        PacketSlice ps = PacketSlice(q.frames[0][ETH_HLEN + IPV4_HLEN_MIN .. q.lens[0]]);
        TcpHeader synAck;
        assert(parseTcpHeader(ps, synAck) && synAck.isSyn() && synAck.isAck());
        immutable uint srvIsn = synAck.seqNum();

        n = buildTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 40002, 3001,
                2001, srvIsn + 1, TCP_ACK, 4096, null, wire[]);
        sh.ingest(wire[0 .. n], 11, sh.txBuf[]);
        uint peerIpBe = 0;
        int peerPort = 0;
        immutable int cfd = Ops.accept(*sh, lfd, &peerIpBe, &peerPort);
        assert(cfd >= 0);

        // SHUT_WR emits FIN|ACK and blocks subsequent writes with -EPIPE (-32).
        immutable size_t beforeFin = q.stagedCount;
        assert(Ops.shutdownWr(*sh, q, cfd, 12) == 0);
        assert(q.stagedCount == beforeFin + 1);
        assert(sh.stats.txFrames == q.stagedCount);
        PacketSlice finPs = PacketSlice(
                q.frames[beforeFin][ETH_HLEN + IPV4_HLEN_MIN .. q.lens[beforeFin]]);
        TcpHeader finHdr;
        assert(parseTcpHeader(finPs, finHdr) && finHdr.isFin() && finHdr.isAck());

        static immutable ubyte[2] extra = ['N', 'O'];
        assert(Ops.send(*sh, q, cfd, extra.ptr, extra.length, 13, 1) == -32);

        // Peer data arriving in FIN_WAIT_1 is still readable via Ops.recv.
        static immutable ubyte[4] tail = ['H', 'A', 'L', 'F'];
        n = buildTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 40002, 3001,
                2001, srvIsn + 2, cast(ubyte)(TCP_ACK | TCP_PSH), 4096, tail[], wire[]);
        sh.ingest(wire[0 .. n], 14, sh.txBuf[]);
        ubyte[16] rxBuf;
        assert(Ops.recv(*sh, cfd, rxBuf.ptr, rxBuf.length) == 4);
        assert(rxBuf[0 .. 4] == tail[]);

        // Closing after shutdownWr succeeds without aborting the slot state.
        assert(Ops.close(*sh, q, cfd, 15) == 0);
    }

    @("FFM ABI v5: FfmShardOpsT.connect completes with the peer handshake")
    @trusted unittest
    {
        alias Ops = FfmShardOpsT!TestLimits;
        auto sh = cast(SocketShardT!TestLimits*) malloc(SocketShardT!TestLimits.sizeof);
        assert(sh !is null);
        scope (exit)
            free(sh);
        memset(sh, 0, SocketShardT!TestLimits.sizeof);

        Ipv4Config cfg;
        cfg.localIp = GUEST_IP;
        cfg.netmask = NETMASK;
        cfg.gateway = PEER_IP;
        cfg.localMac = GUEST_MAC;
        assert((*sh).init(0, 1, cfg));
        sh.stack.arp.update(PEER_IP, PEER_MAC, 1);

        MockTxQueue q;
        immutable int cfd = Ops.socketTcp(*sh);
        assert(cfd >= 0);
        // Connect from the wildcard address, like the preload and the
        // loopback host runtime: the SYN map entry lives under the
        // wildcard key and the reply matches via the wildcard probe.
        assert(Ops.bind(*sh, cfd, 0, 55000) == 0);

        // Bad arguments and a closed socket report before any state moves.
        assert(Ops.connect(*sh, q, -1, ipv4ToBe(PEER_IP), 80, 10, 1) == -22);
        assert(Ops.connect(*sh, q, cfd, ipv4ToBe(PEER_IP), -1, 10, 1) == -22);
        assert(Ops.connect(*sh, q, cfd, ipv4ToBe(PEER_IP), 70000, 10, 1) == -22);

        // An open handshake reports -EINPROGRESS (-115) and stages one SYN.
        assert(Ops.connect(*sh, q, cfd, ipv4ToBe(PEER_IP), 80, 10, 1) == -115);
        assert(q.stagedCount == 1);
        PacketSlice ps = PacketSlice(q.frames[0][ETH_HLEN + IPV4_HLEN_MIN .. q.lens[0]]);
        TcpHeader syn;
        assert(parseTcpHeader(ps, syn) && syn.isSyn() && !syn.isAck());
        assert(syn.dstPort() == 80);
        immutable uint iss = syn.seqNum();
        assert(Ops.soError(*sh, cfd) == 0);

        // SYN-ACK moves the open per deliver_in_2. The stack emits the
        // final ACK; replaying that frame into the shard like the
        // loopback device does completes the open to ESTABLISHED.
        ubyte[256] wire;
        size_t n = buildTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 80,
                55000, iss + 1, iss + 1, cast(ubyte)(TCP_SYN | TCP_ACK), 4096, null, wire[]);
        assert(n > 0);
        immutable size_t beforeSynAck = q.stagedCount;
        size_t txLen = sh.ingest(wire[0 .. n], 11, sh.txBuf[]);
        if (txLen > 0)
            sh.stageTxOrHold(q, txLen);
        assert(q.stagedCount == beforeSynAck + 1); // the client ACK

        immutable size_t ackIdx = beforeSynAck;
        sh.ingest(q.frames[ackIdx][0 .. q.lens[ackIdx]], 12, sh.txBuf[]);
        assert((Ops.ready(*sh, cfd) & NK_FFM_READY_WRITABLE) != 0);
        assert(Ops.soError(*sh, cfd) == 0);
        assert(Ops.connect(*sh, q, cfd, ipv4ToBe(PEER_IP), 80, 13, 1) == -22);

        assert(Ops.close(*sh, q, cfd, 14) == 0);
    }

    @("FFM ABI v5: connect reports ECONNREFUSED on a RST answer")
    @trusted unittest
    {
        alias Ops = FfmShardOpsT!TestLimits;
        auto sh = cast(SocketShardT!TestLimits*) malloc(SocketShardT!TestLimits.sizeof);
        assert(sh !is null);
        scope (exit)
            free(sh);
        memset(sh, 0, SocketShardT!TestLimits.sizeof);

        Ipv4Config cfg;
        cfg.localIp = GUEST_IP;
        cfg.netmask = NETMASK;
        cfg.gateway = PEER_IP;
        cfg.localMac = GUEST_MAC;
        assert((*sh).init(0, 1, cfg));
        sh.stack.arp.update(PEER_IP, PEER_MAC, 1);

        MockTxQueue q;
        immutable int cfd = Ops.socketTcp(*sh);
        assert(cfd >= 0);
        assert(Ops.bind(*sh, cfd, 0, 55001) == 0);
        assert(Ops.connect(*sh, q, cfd, ipv4ToBe(PEER_IP), 9, 10, 1) == -115);
        PacketSlice ps = PacketSlice(q.frames[0][ETH_HLEN + IPV4_HLEN_MIN .. q.lens[0]]);
        TcpHeader syn;
        assert(parseTcpHeader(ps, syn) && syn.isSyn());
        immutable uint iss = syn.seqNum();

        // Peer RST closes the attempt: READABLE | ERROR and ECONNREFUSED.
        ubyte[256] wire;
        // seq 0 lands exactly on rcv_nxt in SYN-SENT: the same
        // placement the host runtime uses for a no-listener RST.
        size_t n = buildTcpFrame(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 9,
                55001, 0, 0, TCP_RST, 4096, null, wire[]);
        assert(n > 0);
        sh.ingest(wire[0 .. n], 11, sh.txBuf[]);
        // soError carries ECONNREFUSED. ready() may already report 0 on
        // the closed descriptor: the sticky error survives the teardown.
        assert(Ops.soError(*sh, cfd) == 111); // ECONNREFUSED

        assert(Ops.close(*sh, q, cfd, 12) == 0);
    }
}
