/// POSIX ABI regression tests [Ticket 4320fdb3f7].
///
/// The posix_netsock C driver (src/netkraft/plat/unikraft/posix_netsock_abi.c)
/// runs only in a Unikraft guest, so this file pins the host-side contracts
/// its fixes depend on: the bridge TX hold when the frame sink reports
/// saturation, the short-write report a stream send returns, one UDP send as
/// one frame with the datagram cap, and the readiness replay for a descriptor
/// a posix socket handle reaches late.
module netkraft.posix_abi_fixes;

import core.stdc.stdlib : free, malloc;
import core.stdc.string : memcmp, memcpy;
import netkraft.net.ipv4.dispatch : Ipv4Config;
import netkraft.net.ipv4.pmtu : DEFAULT_ETHER_MTU;
import netkraft.net.wire.checksum : internetChecksum, tcpChecksum, transportChecksum;
import netkraft.net.wire.endian : writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, ETH_P_IP, EthHeader, IPPROTO_TCP, IPPROTO_UDP,
    IPV4_HLEN_MIN, Ipv4Header, TCP_ACK, TCP_HLEN_MIN, TCP_PSH, TCP_SYN, TcpHeader, UDP_HLEN, UdpHeader,
    parseTcpHeader, writeEthHeader, writeIpv4Header, writeTcpHeader, writeUdpHeader;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;
import netkraft.net.udp.endpoint : UDP_MAX_DATAGRAM;
import netkraft.posix.shard : SocketShard, WAKE_POLLOUT, WAKE_POLLIN;
import netkraft.posix.socket : E_MSGSIZE, POSIX_TX_RING_BYTES, READY_READABLE, SocketError, bridgeAccept, bridgeBind,
    bridgeCreate, bridgeListen, bridgeSendTo, bridgeSetSockHandle, resetPosixBridge;

@safe @nogc nothrow
{

    private enum ushort SERVE_PORT = 80;
    private enum ushort PEER_PORT = 7007;
    private enum ushort UDP_PORT = 9;
    private static immutable ubyte[4] GUEST_IP = [10, 0, 2, 15];
    private static immutable ubyte[4] PEER_IP = [10, 0, 2, 2];
    private static immutable ubyte[4] NETMASK = [255, 255, 255, 0];
    private static immutable ubyte[6] GUEST_MAC = [
        0x52, 0x54, 0x00, 0x12, 0x34, 0x56
    ];
    private static immutable ubyte[6] PEER_MAC = [
        0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc
    ];

    // Stand-in posix socket handles. The bridge stores them opaquely and the
    // shard only compares them, so an address of a global is enough.
    private ubyte handleTagA;
    private ubyte handleTagB;

    // Frame sink state. The sink returns 1 when it took the frame and 0 when
    // the device is full. The bridge holds a refused frame and retries it.
    private bool sinkSaturated;
    private size_t sinkCalls;
    private size_t sinkDelivered;
    private ubyte[2048][2] sinkFrames;
    private size_t[2] sinkFrameLen;
    private ubyte[2048] refusedFrame;
    private size_t refusedLen;

    private void resetSink()
    {
        sinkSaturated = false;
        sinkCalls = 0;
        sinkDelivered = 0;
        sinkFrameLen[] = 0;
        refusedLen = 0;
    }

    private int sinkFramesFn(const(ubyte)* data, size_t len) @trusted @nogc nothrow
    {
        sinkCalls += 1;
        if (sinkSaturated || len > sinkFrames[0].length)
        {
            if (len <= refusedFrame.length)
            {
                refusedFrame[0 .. len] = data[0 .. len];
                refusedLen = len;
            }
            return 0; // transient device saturation
        }
        immutable size_t slot = sinkDelivered % sinkFrames.length;
        sinkFrames[slot][0 .. len] = data[0 .. len];
        sinkFrameLen[slot] = len;
        sinkDelivered += 1;
        return 1;
    }

    // Wake recorder state. One entry per delivered readiness delta.
    private struct WakeRec
    {
        int fd;
        int evset;
        int evclr;
    }

    private WakeRec[64] wakeLog;
    private size_t wakeCount;

    private void resetWakeLog()
    {
        wakeCount = 0;
    }

    private void recordWake(int shardId, int fd, int evset, int evclr, void* ctx) @trusted @nogc nothrow
    {
        if (wakeCount >= wakeLog.length)
            return;
        wakeLog[wakeCount] = WakeRec(fd, evset, evclr);
        wakeCount += 1;
    }

    /// Last recorded delta for fd, or null when none was recorded.
    private const(WakeRec)* lastWake(int fd)
    {
        for (size_t i = wakeCount; i > 0; i--)
        {
            if (wakeLog[i - 1].fd == fd)
                return &wakeLog[i - 1];
        }
        return null;
    }

    private bool sawWake(int fd, int mask)
    {
        for (size_t i = 0; i < wakeCount; i++)
        {
            if (wakeLog[i].fd == fd && (wakeLog[i].evset & mask) != 0)
                return true;
        }
        return false;
    }

    private T* allocShard(T)() @trusted @nogc nothrow
    {
        auto p = cast(T*) malloc(T.sizeof);
        assert(p !is null);
        static immutable T proto;
        memcpy(p, &proto, T.sizeof);
        return p;
    }

    private Ipv4Config guestCfg() pure
    {
        Ipv4Config cfg;
        cfg.localIp = GUEST_IP;
        cfg.netmask = NETMASK;
        cfg.gateway = PEER_IP;
        cfg.localMac = GUEST_MAC;
        return cfg;
    }

    /// Brings up one shard with the frame sink and the wake recorder bound.
    private SocketShard* armedShard() @trusted
    {
        resetPosixBridge();
        resetSink();
        resetWakeLog();
        auto sh = allocShard!SocketShard();
        immutable Ipv4Config cfg = guestCfg();
        assert((*sh).init(0, 1, cfg));
        sh.stack.arp.update(PEER_IP, PEER_MAC, 1);
        sh.setWakeCallback(&recordWake);
        assert(sh.registerWithBridge(&sinkFramesFn));
        return sh;
    }

    private size_t buildTcpWire(const ref ubyte[6] dstMac, const ref ubyte[6] srcMac,
            const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, ushort srcPort,
            ushort dstPort, uint seq, uint ack, ubyte flags, ushort window,
            const(ubyte)[] payload, ubyte[] frame) pure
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

    private size_t buildUdpWire(const ref ubyte[6] dstMac, const ref ubyte[6] srcMac,
            const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, ushort srcPort,
            ushort dstPort, const(ubyte)[] payload, ubyte[] frame) pure
    {
        immutable size_t udpLen = UDP_HLEN + payload.length;
        immutable size_t totalLen = IPV4_HLEN_MIN + udpLen;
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
        ip.protocol = IPPROTO_UDP;
        ip.srcAddr = srcIp;
        ip.dstAddr = dstIp;

        UdpHeader uh;
        uh.srcPort(srcPort);
        uh.dstPort(dstPort);
        uh.length(cast(ushort) udpLen);
        uh.checksum(0);

        auto fs = MutPacketSlice(frame[0 .. frameLen]);
        if (!writeEthHeader(fs, eth) || !writeIpv4Header(fs, ip))
            return 0;
        immutable size_t udpOff = ETH_HLEN + IPV4_HLEN_MIN;
        auto us = MutPacketSlice(frame[udpOff .. udpOff + udpLen]);
        if (!writeUdpHeader(us, uh) || !us.writeBytes(payload))
            return 0;
        ushort csum = transportChecksum(srcIp, dstIp, IPPROTO_UDP, frame[udpOff .. udpOff + udpLen]);
        if (csum == 0)
            csum = 0xFFFF;
        writeU16BE(frame[udpOff + 6 .. udpOff + 8], csum);
        writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12],
                internetChecksum(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]));
        return frameLen;
    }

    /// Accepts one child through the bridge. The out params are locals, so
    /// the call sits in a trusted block.
    private int acceptChild(int srv) @trusted @nogc nothrow
    {
        ubyte[4] pip;
        int pport;
        return bridgeAccept(srv, pip.ptr, &pport);
    }

    /// Completes one handshake on the listener and returns the child fd.
    /// sisn carries out the server initial sequence number.
    private int wireChild(SocketShard* sh, int srv, ushort sport, uint cisn,
            out uint sisn, ulong nowMs, ubyte[] txOut)
    {
        cast(void) txOut; // with the sink wired, frames arrive at sinkFrames
        resetSink();
        ubyte[256] f;
        size_t n = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, sport,
                SERVE_PORT, cisn, 0, TCP_SYN, 4096, null, f[]);
        assert(n > 0);
        immutable size_t txLen = sh.ingest(f[0 .. n], nowMs, txOut);
        // Ticket c2c1669fc1: the wired sink owns emitted frames, so the
        // buffer-return contract is empty and the SYN,ACK was delivered.
        assert(txLen == 0);
        assert(sinkDelivered == 1);
        immutable size_t flen = sinkFrameLen[0];
        assert(flen >= ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN);
        PacketSlice ps = PacketSlice(sinkFrames[0][ETH_HLEN + IPV4_HLEN_MIN .. flen]);
        TcpHeader synAck;
        assert(parseTcpHeader(ps, synAck) && synAck.isSyn() && synAck.isAck());
        assert(synAck.ackNum() == cisn + 1);
        sisn = synAck.seqNum();

        n = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, sport,
                SERVE_PORT, cisn + 1, sisn + 1, TCP_ACK, 4096, null, f[]);
        assert(n > 0);
        assert(sh.ingest(f[0 .. n], nowMs + 1, txOut) == 0); // ACK is not answered

        return acceptChild(srv);
    }

    // -------------------------------------------------------------------
    // Bridge TX hold (socket.d pushShard)
    // -------------------------------------------------------------------

    @("posix ABI: a saturated frame sink holds the frame and the next push retries it")
    @trusted unittest
    {
        auto sh = armedShard();
        scope (exit)
            free(sh);

        int ufd = bridgeCreate(2); // SOCK_DGRAM
        assert(ufd >= 0);
        assert(bridgeBind(ufd, GUEST_IP.ptr, UDP_PORT) == 0);

        ubyte[32] first;
        first[] = 0x41;
        sinkSaturated = true;
        assert(bridgeSendTo(ufd, PEER_IP.ptr, PEER_PORT, first.ptr,
                first.length, 10) == first.length); // the stack still takes the datagram
        assert(sinkCalls == 1);
        assert(sinkDelivered == 0); // nothing reached the wire
        immutable size_t held = refusedLen;
        assert(held > 0);

        // The device drains. The next bridge call must send the held frame
        // first and keep the wire order.
        sinkSaturated = false;
        sinkCalls = 0;
        sinkDelivered = 0;
        ubyte[33] second;
        second[] = 0x42;
        assert(bridgeSendTo(ufd, PEER_IP.ptr, PEER_PORT, second.ptr,
                second.length, 20) == second.length);
        assert(sinkCalls == 2);
        assert(sinkDelivered == 2);
        assert(sinkFrameLen[0] == held);
        assert(memcmp(sinkFrames[0].ptr, refusedFrame.ptr, held) == 0);
        assert(sinkFrameLen[1] == held + 1); // the newer, longer frame
    }

    @("posix ABI: a held frame is retried first and never overtaken")
    @trusted unittest
    {
        auto sh = armedShard();
        scope (exit)
            free(sh);

        int ufd = bridgeCreate(2);
        assert(ufd >= 0);
        assert(bridgeBind(ufd, GUEST_IP.ptr, UDP_PORT) == 0);

        ubyte[24] first;
        first[] = 0x41;
        sinkSaturated = true;
        assert(bridgeSendTo(ufd, PEER_IP.ptr, PEER_PORT, first.ptr,
                first.length, 10) == first.length);
        assert(sinkDelivered == 0);
        immutable size_t held = refusedLen;
        assert(held > 0);

        // Still saturated: the held frame keeps its place and the sink sees
        // one attempt per push. The newer frame cannot overtake it, so this
        // push drops it; a stream retransmits those bytes on its own timer.
        sinkCalls = 0;
        ubyte[24] second;
        second[] = 0x42;
        assert(bridgeSendTo(ufd, PEER_IP.ptr, PEER_PORT, second.ptr,
                second.length, 20) == second.length);
        assert(sinkCalls == 1);
        assert(sinkDelivered == 0);
        assert(refusedLen == held); // the same held frame was attempted again

        // Once the device drains, the held frame goes out byte-identical.
        sinkSaturated = false;
        sinkCalls = 0;
        ubyte[8] third;
        third[] = 0x43;
        assert(bridgeSendTo(ufd, PEER_IP.ptr, PEER_PORT, third.ptr,
                third.length, 30) == third.length);
        assert(sinkDelivered == 2);
        assert(sinkFrameLen[0] == held);
        assert(memcmp(sinkFrames[0].ptr, refusedFrame.ptr, held) == 0);
    }

    // -------------------------------------------------------------------
    // Short-write contract (nk_sendmsg, nk_write)
    // -------------------------------------------------------------------

    @("posix ABI: a stream send reports a short write and consumes only that much")
    @trusted unittest
    {
        auto sh = armedShard();
        scope (exit)
            free(sh);

        int srv = bridgeCreate(1); // SOCK_STREAM
        assert(srv >= 0);
        assert(bridgeBind(srv, GUEST_IP.ptr, SERVE_PORT) == 0);
        assert(bridgeListen(srv, 4) == 0);

        ubyte[2048] txOut;
        uint sisn = 0;
        int child = wireChild(sh, srv, 30000, 1000, sisn, 10, txOut[]);

        // Fill most of the transmit ring, then ask for more than the space
        // left. The stack reports the byte count it took and consumes just
        // that much, so nk_send_iov can stop on the short write and hand the
        // partial count back to the application.
        ubyte[2000] bulk;
        bulk[] = 0x41;
        size_t written, txLen;
        assert(sh.table.send(child, bulk[], 30, txOut[], written, txLen) == SocketError.ok);
        assert(written == bulk.length);

        ubyte[100] more;
        more[] = 0x42;
        assert(sh.table.send(child, more[], 40, txOut[], written, txLen) == SocketError.ok);
        assert(written > 0 && written < more.length); // a real short write

        // Exactly the reported bytes were consumed: the ring is full now, so
        // a further send takes nothing.
        ubyte[8] tail;
        tail[] = 0x43;
        assert(sh.table.send(child, tail[], 50, txOut[], written, txLen) == SocketError.wouldBlock);
        assert(written == 0);
    }

    // -------------------------------------------------------------------
    // One UDP send is one datagram, capped at the UDP limit
    // -------------------------------------------------------------------

    @("posix ABI: one UDP send emits one frame; an over-cap datagram is refused")
    @trusted unittest
    {
        auto sh = armedShard();
        scope (exit)
            free(sh);

        int ufd = bridgeCreate(2);
        assert(ufd >= 0);
        assert(bridgeBind(ufd, GUEST_IP.ptr, UDP_PORT) == 0);

        // nk_send_iov gathers the iovecs into one block of at most
        // UDP_MAX_DATAGRAM bytes and sends it once, so the sink sees one
        // frame instead of one frame per buffer.
        ubyte[UDP_MAX_DATAGRAM] datagram;
        datagram[] = 0x55;
        sinkCalls = 0;
        assert(bridgeSendTo(ufd, PEER_IP.ptr, PEER_PORT, datagram.ptr,
                datagram.length, 60) == datagram.length);
        assert(sinkCalls == 1);
        assert(sinkDelivered == 1);

        // A datagram over the cap never reaches the wire. The stack
        // reports EMSGSIZE after any required implicit bind.
        ubyte[UDP_MAX_DATAGRAM + 1] over;
        over[] = 0x56;
        sinkCalls = 0;
        assert(bridgeSendTo(ufd, PEER_IP.ptr, PEER_PORT, over.ptr, over.length, 70) == -E_MSGSIZE);
        assert(sinkCalls == 0);
    }

    // -------------------------------------------------------------------
    // Readiness replay for a descriptor tracked late
    // -------------------------------------------------------------------

    @("posix ABI: a handle attached after the wake pass replays the readable edge")
    @trusted unittest
    {
        auto sh = armedShard();
        scope (exit)
            free(sh);

        int ufd = bridgeCreate(2);
        assert(ufd >= 0);
        assert(bridgeBind(ufd, GUEST_IP.ptr, UDP_PORT) == 0);

        ubyte[2048] rx, txOut;
        ubyte[4] msg1 = ['g', 'e', 't', '!'];
        immutable size_t n1 = buildUdpWire(GUEST_MAC, PEER_MAC, PEER_IP,
                GUEST_IP, PEER_PORT, UDP_PORT, msg1[], rx[]);
        assert(n1 > 0);
        sh.ingest(rx[0 .. n1], 30, txOut[]);
        assert((sh.table.ready(ufd) & READY_READABLE) != 0);

        // The wake pass runs while no posix socket handle exists. It commits
        // the level, and the real bridge drops the delta because no file can
        // be woken yet.
        resetWakeLog();
        assert(sh.deliverReadiness() >= 1);
        assert(sawWake(ufd, WAKE_POLLIN));
        resetWakeLog();
        assert(!sh.table.anyWakeEvents());
        assert(sh.deliverReadiness() == 0);
        assert(!sawWake(ufd, WAKE_POLLIN));

        // A second datagram dirties the descriptor, then a poll hook or the
        // accept path attaches the handle. The pass must replay the level so
        // the application sees the readable edge once.
        ubyte[4] msg2 = ['m', 'o', 'r', 'e'];
        immutable size_t n2 = buildUdpWire(GUEST_MAC, PEER_MAC, PEER_IP,
                GUEST_IP, PEER_PORT, UDP_PORT, msg2[], rx[]);
        sh.ingest(rx[0 .. n2], 40, txOut[]);
        bridgeSetSockHandle(ufd, &handleTagA);

        resetWakeLog();
        assert(sh.deliverReadiness() >= 1);
        const(WakeRec)* w = lastWake(ufd);
        assert(w !is null);
        assert((w.evset & WAKE_POLLIN) != 0);
        assert(w.evclr == 0); // replayed from the closed state
        // The replay happens once: the next pass sees no transition.
        resetWakeLog();
        assert(sh.deliverReadiness() == 0);
        assert(lastWake(ufd) is null);
    }

    @("posix ABI: an accepted child reports its edge after the handle attaches")
    @trusted unittest
    {
        auto sh = armedShard();
        scope (exit)
            free(sh);

        int srv = bridgeCreate(1);
        assert(srv >= 0);
        assert(bridgeBind(srv, GUEST_IP.ptr, SERVE_PORT) == 0);
        assert(bridgeListen(srv, 4) == 0);

        ubyte[2048] txOut;
        uint sisn = 0;
        int child = wireChild(sh, srv, 30010, 2000, sisn, 10, txOut[]);

        // One data segment arrives for the child while it is untracked.
        ubyte[512] rx;
        ubyte[2048] out2;
        ubyte[1] data1 = ['A'];
        immutable size_t n1 = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP,
                30010, SERVE_PORT, 2001, sisn + 1, TCP_ACK | TCP_PSH, 4096, data1[], rx[]);
        assert(n1 > 0);
        sh.ingest(rx[0 .. n1], 20, out2[]);
        assert((sh.table.ready(child) & READY_READABLE) != 0);

        resetWakeLog();
        assert(sh.deliverReadiness() >= 1); // level committed, delta undeliverable
        resetWakeLog();

        // More data dirties the child, then accept() tracking attaches the
        // handle. The child level is already readable and writable, so only a
        // replay from the closed state can report it again.
        ubyte[1] data2 = ['B'];
        immutable size_t n2 = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP,
                30010, SERVE_PORT, 2002, sisn + 1, TCP_ACK | TCP_PSH, 4096, data2[], rx[]);
        assert(n2 > 0);
        sh.ingest(rx[0 .. n2], 25, out2[]);
        bridgeSetSockHandle(child, &handleTagB);

        resetWakeLog();
        assert(sh.deliverReadiness() >= 1);
        const(WakeRec)* w = lastWake(child);
        assert(w !is null);
        assert(w.evset == (WAKE_POLLIN | WAKE_POLLOUT));
        assert(w.evclr == 0);
    }

    @("posix ABI: a detached handle keeps the close transition of a child")
    @trusted unittest
    {
        auto sh = armedShard();
        scope (exit)
            free(sh);

        int srv = bridgeCreate(1);
        assert(srv >= 0);
        assert(bridgeBind(srv, GUEST_IP.ptr, SERVE_PORT) == 0);
        assert(bridgeListen(srv, 4) == 0);

        ubyte[2048] txOut;
        uint sisn = 0;
        int child = wireChild(sh, srv, 30020, 3000, sisn, 10, txOut[]);
        bridgeSetSockHandle(child, &handleTagA);
        resetWakeLog();
        assert(sh.deliverReadiness() >= 1);

        // Closing clears the handle and moves ready() to the empty level. The
        // pass must still report the falling edge, not a fresh rising one.
        resetWakeLog();
        size_t txLen;
        assert(sh.table.close(child, 40, txOut[], txLen) == SocketError.ok);
        assert(sh.deliverReadiness() >= 1);
        const(WakeRec)* w = lastWake(child);
        assert(w !is null);
        assert((w.evclr & WAKE_POLLOUT) != 0);
        assert(w.evset == 0);
    }

    // Ticket 1289ad1f34: the level may drop and rise again between two
    // wake passes. The snapshot then reports no transition, and a
    // parked consumer sleeps forever. These three cases replay the
    // edge the latched dip records.

    @("posix ABI: a TX ring bound between passes replays the writable edge")
    @trusted unittest
    {
        auto sh = armedShard();
        scope (exit)
            free(sh);

        int srv = bridgeCreate(1);
        assert(srv >= 0);
        assert(bridgeBind(srv, GUEST_IP.ptr, SERVE_PORT) == 0);
        assert(bridgeListen(srv, 4) == 0);

        ubyte[2048] txOut;
        uint sisn = 0;
        int child = wireChild(sh, srv, 30040, 5000, sisn, 10, txOut[]);
        bridgeSetSockHandle(child, &handleTagA);
        resetWakeLog();
        assert(sh.deliverReadiness() >= 1); // snapshot holds the writable level

        // The app fills the ring to its bound. No wake pass runs in
        // this window: this models the worker parked on EPOLLOUT.
        ubyte[1024] chunk;
        chunk[] = 0x42;
        size_t filled;
        for (int tries = 0; tries < 16; ++tries)
        {
            const long w = bridgeSendTo(child, PEER_IP.ptr, PEER_PORT,
                    chunk.ptr, chunk.length, 20);
            if (w <= 0)
                break;
            filled += cast(size_t) w;
            if (w < chunk.length)
                break;
        }
        assert(filled == POSIX_TX_RING_BYTES);

        // The peer acknowledgement of the emitted bytes arrives
        // before the next pass runs. The ring empties, the level
        // rises, and the snapshot never saw it drop.
        immutable uint emitted = POSIX_TX_RING_BYTES < 4096 ? POSIX_TX_RING_BYTES : 4096;
        ubyte[512] rx;
        immutable size_t n = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP,
                30040, SERVE_PORT, 5001, sisn + 1 + emitted, TCP_ACK, 4096, null, rx[]);
        assert(n > 0);
        assert(sh.ingest(rx[0 .. n], 30, txOut[]) >= 0);

        resetWakeLog();
        assert(sh.deliverReadiness() >= 1);
        const(WakeRec)* w = lastWake(child);
        assert(w !is null);
        assert((w.evset & WAKE_POLLOUT) != 0); // replayed rising edge
        assert(w.evclr == 0);

        // The replay happens once: the next pass sees no transition.
        resetWakeLog();
        assert(sh.deliverReadiness() == 0);
        assert(lastWake(child) is null);
    }

    @("posix ABI: an RX drain between passes replays the readable edge")
    @trusted unittest
    {
        auto sh = armedShard();
        scope (exit)
            free(sh);

        int srv = bridgeCreate(1);
        assert(srv >= 0);
        assert(bridgeBind(srv, GUEST_IP.ptr, SERVE_PORT) == 0);
        assert(bridgeListen(srv, 4) == 0);

        ubyte[2048] txOut;
        uint sisn = 0;
        int child = wireChild(sh, srv, 30050, 6000, sisn, 10, txOut[]);
        bridgeSetSockHandle(child, &handleTagA);
        resetWakeLog();
        assert(sh.deliverReadiness() >= 1);

        ubyte[512] rx;
        ubyte[1] d1 = ['A'];
        immutable size_t n1 = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP,
                30050, SERVE_PORT, 6001, sisn + 1, TCP_ACK | TCP_PSH, 4096, d1[], rx[]);
        assert(n1 > 0);
        assert(sh.ingest(rx[0 .. n1], 20, txOut[]) >= 0);
        resetWakeLog();
        assert(sh.deliverReadiness() >= 1);
        assert(sawWake(child, WAKE_POLLIN)); // snapshot holds the readable level

        // The app drains the one byte. No wake pass runs in this
        // window: this models the reader parked on EPOLLIN.
        ubyte[8] buf;
        size_t rn;
        assert(sh.table.recv(child, buf[], rn) == SocketError.ok);
        assert(rn == 1);

        // The next segment arrives before the next pass runs. The
        // level rises, and the snapshot never saw it drop.
        ubyte[1] d2 = ['B'];
        immutable size_t n2 = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP,
                30050, SERVE_PORT, 6002, sisn + 1, TCP_ACK | TCP_PSH, 4096, d2[], rx[]);
        assert(n2 > 0);
        assert(sh.ingest(rx[0 .. n2], 30, txOut[]) >= 0);

        resetWakeLog();
        assert(sh.deliverReadiness() >= 1);
        const(WakeRec)* w = lastWake(child);
        assert(w !is null);
        assert((w.evset & WAKE_POLLIN) != 0); // replayed rising edge
    }

    @("posix ABI: a drained UDP queue between passes replays the readable edge")
    @trusted unittest
    {
        auto sh = armedShard();
        scope (exit)
            free(sh);

        int ufd = bridgeCreate(2);
        assert(ufd >= 0);
        assert(bridgeBind(ufd, GUEST_IP.ptr, UDP_PORT) == 0);

        ubyte[2048] rx, txOut;
        ubyte[4] m1 = ['o', 'n', 'e', '!'];
        immutable size_t n1 = buildUdpWire(GUEST_MAC, PEER_MAC, PEER_IP,
                GUEST_IP, PEER_PORT, UDP_PORT, m1[], rx[]);
        assert(n1 > 0);
        sh.ingest(rx[0 .. n1], 30, txOut[]);
        bridgeSetSockHandle(ufd, &handleTagA);
        resetWakeLog();
        assert(sh.deliverReadiness() >= 1);

        // The app takes the only datagram. No wake pass runs in this
        // window.
        ubyte[16] buf;
        size_t rn;
        ubyte[4] sip;
        ushort uport;
        assert(sh.table.recvFrom(ufd, buf[], rn, sip, uport) == SocketError.ok);
        assert(rn == 4);

        ubyte[4] m2 = ['t', 'w', 'o', '!'];
        immutable size_t n2 = buildUdpWire(GUEST_MAC, PEER_MAC, PEER_IP,
                GUEST_IP, PEER_PORT, UDP_PORT, m2[], rx[]);
        assert(n2 > 0);
        sh.ingest(rx[0 .. n2], 40, txOut[]);

        resetWakeLog();
        assert(sh.deliverReadiness() >= 1);
        const(WakeRec)* w = lastWake(ufd);
        assert(w !is null);
        assert((w.evset & WAKE_POLLIN) != 0); // replayed rising edge
    }

    @("posix ABI: a drained accept backlog between passes replays the readable edge")
    @trusted unittest
    {
        auto sh = armedShard();
        scope (exit)
            free(sh);

        int srv = bridgeCreate(1);
        assert(srv >= 0);
        assert(bridgeBind(srv, GUEST_IP.ptr, SERVE_PORT) == 0);
        assert(bridgeListen(srv, 4) == 0);
        bridgeSetSockHandle(srv, &handleTagA);

        void queueConn(ushort sport, uint cisn, ulong nowMs)
        {
            resetSink();
            ubyte[256] f;
            ubyte[2048] txOut;
            size_t n = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, sport,
                    SERVE_PORT, cisn, 0, TCP_SYN, 4096, null, f[]);
            assert(n > 0);
            assert(sh.ingest(f[0 .. n], nowMs, txOut[]) == 0);
            assert(sinkDelivered == 1);
            immutable size_t flen = sinkFrameLen[0];
            PacketSlice ps = PacketSlice(sinkFrames[0][ETH_HLEN + IPV4_HLEN_MIN .. flen]);
            TcpHeader synAck;
            assert(parseTcpHeader(ps, synAck) && synAck.isSyn() && synAck.isAck());
            n = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, sport,
                    SERVE_PORT, cisn + 1, synAck.seqNum() + 1, TCP_ACK, 4096, null, f[]);
            assert(n > 0);
            assert(sh.ingest(f[0 .. n], nowMs + 1, txOut[]) == 0);
        }

        // Connection #1 arrives and completes handshake into the listener backlog.
        queueConn(30060, 7000, 10);

        resetWakeLog();
        assert(sh.deliverReadiness() >= 1);
        assert(sawWake(srv, WAKE_POLLIN)); // snapshot holds listener readable

        // The app drains the listener backlog to empty (and hits EAGAIN).
        // No wake pass runs in this window: models an EPOLLET acceptor parking.
        int c1;
        ubyte[4] pip;
        ushort pport;
        assert(sh.table.accept(srv, c1, pip, pport) == SocketError.ok);
        int cEmpty;
        assert(sh.table.accept(srv, cEmpty, pip, pport) == SocketError.wouldBlock);

        // Connection #2 arrives before the next wake pass runs. The listener
        // backlog is non-empty again, while prevReady never observed 0.
        queueConn(30061, 8000, 20);

        resetWakeLog();
        assert(sh.deliverReadiness() >= 1);
        const(WakeRec)* w = lastWake(srv);
        assert(w !is null);
        assert((w.evset & WAKE_POLLIN) != 0); // replayed rising edge [Ticket 04c31c870b]

        // The replay happens once: the next pass sees no transition.
        resetWakeLog();
        assert(sh.deliverReadiness() == 0);
        assert(lastWake(srv) is null);
    }

    @("posix ABI: index reuse still resets the wake snapshot")
    @trusted unittest
    {
        auto sh = armedShard();
        scope (exit)
            free(sh);

        ubyte[2048] txOut;
        int a = bridgeCreate(2);
        assert(a >= 0);
        resetWakeLog();
        assert(sh.deliverReadiness() >= 1); // a fresh socket is writable
        assert((lastWake(a).evset & WAKE_POLLOUT) != 0);

        size_t txLen;
        assert(sh.table.close(a, 10, txOut[], txLen) == SocketError.ok);
        int b = bridgeCreate(2);
        assert(b == a); // the index is reused

        // The new session must report its level from the closed state again.
        // Without the generation reset the snapshot would already match it.
        resetWakeLog();
        assert(sh.deliverReadiness() >= 1);
        const(WakeRec)* w = lastWake(b);
        assert(w !is null);
        assert((w.evset & WAKE_POLLOUT) != 0);
        assert(w.evclr == 0);
    }

    @("posix ABI: zero-initialized (.bss / = void) SocketShard initializes cleanly")
    @trusted unittest
    {
        import core.stdc.string : memset;

        resetPosixBridge();
        resetSink();
        resetWakeLog();

        auto sh = cast(SocketShard*) malloc(SocketShard.sizeof);
        assert(sh !is null);
        scope (exit)
            free(sh);

        // Simulate a static `__gshared SocketShard shard = void;` placed in .bss
        // (all bytes zero, bypassing D's .rodata __initZ template).
        memset(sh, 0, SocketShard.sizeof);

        immutable Ipv4Config cfg = guestCfg();
        assert((*sh).init(0, 1, cfg));
        sh.stack.arp.update(PEER_IP, PEER_MAC, 1);
        sh.setWakeCallback(&recordWake);
        assert(sh.registerWithBridge(&sinkFramesFn));

        // Verify non-zero defaults were restored by init() / link().
        // The .bss shard starts with every field zero, so these values
        // prove init() ran its default restorations. [Ticket f8518e704f
        // removed the old nextIpId probe: TX Identification is now zero.]
        assert(sh.stack.config.mtu == DEFAULT_ETHER_MTU);
        assert(sh.stack.config.defaultTtl == 64);
        assert(sh.strictSteering);

        int srv = bridgeCreate(1);
        assert(srv >= 0);
        assert(bridgeBind(srv, GUEST_IP.ptr, SERVE_PORT) == 0);
        assert(bridgeListen(srv, 4) == 0);

        // Complete a 3-way TCP handshake on the .bss-initialized shard.
        ubyte[256] f;
        ubyte[2048] txOut;
        size_t n = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 31001,
                SERVE_PORT, 9000, 0, TCP_SYN, 4096, null, f[]);
        assert(n > 0);
        assert(sh.ingest(f[0 .. n], 10, txOut[]) == 0);
        assert(sinkDelivered == 1);
        immutable size_t flen = sinkFrameLen[0];
        PacketSlice ps = PacketSlice(sinkFrames[0][ETH_HLEN + IPV4_HLEN_MIN .. flen]);
        TcpHeader synAck;
        assert(parseTcpHeader(ps, synAck) && synAck.isSyn() && synAck.isAck());
        n = buildTcpWire(GUEST_MAC, PEER_MAC, PEER_IP, GUEST_IP, 31001,
                SERVE_PORT, 9001, synAck.seqNum() + 1, TCP_ACK, 4096, null, f[]);
        assert(n > 0);
        assert(sh.ingest(f[0 .. n], 11, txOut[]) == 0);

        int cli;
        ubyte[4] pip;
        ushort pport;
        assert(sh.table.accept(srv, cli, pip, pport) == SocketError.ok);
        assert(cli >= 0 && pport == 31001);
    }

}
