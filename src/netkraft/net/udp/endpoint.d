/// Runtime UDP endpoint: bind table, checksum handling, and demultiplexing.
///
/// UDP is stateless (RFC 768). This module owns a fixed-capacity bind
/// table. One entry maps one local port to one receive slot. The table
/// never allocates at runtime.
///
/// Ipv4Stack.receiveFrame reports protocol-17 payloads with the
/// deliverUdp event. receive() hands that payload plus the received
/// frame to this endpoint. receive() then verifies, demultiplexes, and
/// queues the datagram.
///
/// Receive checksum rule: a zero checksum field means the sender did
/// not compute a checksum. RFC 768 makes the checksum optional on IPv4.
/// This stack accepts such a datagram as unverified. It drops a
/// datagram whose nonzero checksum fails.
///
/// Send rule: send() writes the 8-byte UDP header, computes the
/// checksum over the IPv4 pseudo-header plus the datagram, and maps a
/// zero result to 0xFFFF as RFC 768 requires. bind(0) and
/// sendWildcard() pick a port from 49152..65535 (RFC 6335 private use).
///
/// Closed-port rule: a unicast datagram for a port with no bound slot
/// is dropped. The endpoint then asks Ipv4Stack.buildPortUnreachable
/// for an ICMP Port Unreachable reply. Broadcast, multicast, and
/// null-source datagrams never trigger that error (RFC 1122 sections
/// 3.1.2.3 and 3.2.3).
module netkraft.net.udp.endpoint;

import netkraft.meta.config : ScaleLimits, SocketLimits, TestLimits, isValidSocketLimits;
import netkraft.net.classify : ClassifyVerdict, PolicyState, QUIC_DCID_LEN, QUIC_RETRY_TOKEN_LEN,
    buildStatelessQuicRetryFrame, parseQuicInitialPrefix, verifyQuicRetryToken, writeQuicDcidTag;
import netkraft.net.flow_table : FlowTuple;
import netkraft.net.ipv4.dispatch : Ipv4Config, Ipv4DispatchResult, Ipv4RxEvent, Ipv4Stack;
import netkraft.net.ipv4.route : isBroadcastIp, isMulticastIp, isZeroIp;
import netkraft.net.ipv6.dispatch : Ipv6DispatchResult, Ipv6RxEvent, Ipv6Stack;
import netkraft.net.ipv6.route : isMulticastIp6, isZeroIp6;
import netkraft.net.wire.checksum : ipv6PartialChecksumSeed, ipv6TransportChecksum,
    partialChecksumSeed, transportChecksum, udpChecksum, udpv6Checksum;
import netkraft.net.wire.endian : writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, IPPROTO_UDP, IPV4_HLEN_MIN,
    UDP_HLEN, Ipv4Header, UdpHeader, parseUdpHeader, writeUdpHeader;
import netkraft.net.wire.ipv6 : IPV6_HLEN;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;

@safe @nogc nothrow:

/// Concurrently bound sockets for the default test limits.
enum size_t UDP_MAX_SOCKETS = TestLimits.maxUdp;

/// Queued datagrams kept per socket before the application pops them.
enum size_t UDP_RX_QUEUE_LEN = 4;

/// Largest payload this endpoint carries: Ethernet MTU minus the IPv4
/// and UDP headers (1500 - 20 - 8).
enum size_t UDP_MAX_DATAGRAM = 1472;

/// First and last port of the private-use range for ephemeral binds.
enum ushort UDP_EPHEMERAL_FIRST = 49152;
enum ushort UDP_EPHEMERAL_LAST = 65535;

/// Outcome of handing one received UDP datagram to the endpoint.
enum UdpRxAction : ubyte
{
    ignored = 0, // frame was not a deliverUdp dispatch result
    delivered = 1, // queued for the bound socket
    noPort = 2, // no slot bound the destination port
    badChecksum = 3, // nonzero checksum failed verification
    badLength = 4, // header missing or length inconsistent
    queueFull = 5, // bound slot holds its queue limit already
    quicRetry = 6, // stateless QUIC Retry frame emitted
}

/// Result of UdpEndpoint.receive and UdpEndpoint.receiveDatagram.
struct UdpRxResult
{
    UdpRxAction action;
    int socketIndex; // bound slot, or -1 when not delivered
    bool icmpTx; // true when an ICMP error frame was written
    bool quicRetryTx; // true when a stateless QUIC Retry frame was written
    size_t txLen; // length of that frame in txFrameBuf
}

/// One queued receive: source address (IPv4 or IPv6), source port, and payload copy.
/// Also carries destination address, TOS/traffic class, and TTL/hop limit
/// so QUIC and PKTINFO consumers see the IP metadata. [Ticket 8ed5a0d3cc]
struct UdpPacket
{
@safe @nogc nothrow pure:
    ubyte[4] srcIp;
    ushort srcPort;
    size_t length;
    ubyte[UDP_MAX_DATAGRAM] data;
    bool isIpv6;
    ubyte[16] srcIp6;
    ubyte[4] dstIp;
    ubyte[16] dstIp6;
    ubyte tos; // DSCP (6 bits) and ECN (2 bits), or IPv6 traffic class
    ubyte ttl; // IPv4 TTL or IPv6 hop limit
}

private extern (C) void* mmap(void* addr, size_t length, int prot, int flags, int fd, long offset) @system @nogc nothrow;
private extern (C) int munmap(void* addr, size_t length) @system @nogc nothrow;
private extern (C) const(char)* getenv(const(char)* name) @system @nogc nothrow;

/// Default runtime depth of the external UDP receive arena per socket.
enum uint UDP_RING_PKTS_DEFAULT = 256;

/// True when `n` is a valid external arena depth: power of 2 in 16..4096.
bool isValidUdpRingPkts(uint n) pure
{
    return n >= 16 && n <= 4096 && (n & (n - 1)) == 0;
}

/// One bound socket slot: local port plus its receive ring.
/// QLEN is the inline ring size. With `ext` the ring lives in an external
/// demand-paged arena and `rxQueue` points into it.
struct UdpSocketT(size_t QLEN, bool ext = false)
{
@safe @nogc nothrow:
    bool bound;
    ushort localPort;
    bool reusePort;
    bool isIpv6;
    bool v6Only;
    bool hasLocalIp;
    ubyte[4] localIp;
    ubyte[16] localIp6;
    bool hasPeer;
    bool peerIsIpv6;
    ubyte[4] peerIp;
    ubyte[16] peerIp6;
    ushort peerPort;
    static if (ext)
    {
        UdpPacket* rxQueue;
        size_t rxCap;
    }
    else
    {
        UdpPacket[QLEN] rxQueue;
        enum size_t rxCap = QLEN;
    }
    size_t rxHead;
    size_t rxCount;

    /// Pointer to ring entry `i` (already reduced modulo rxCap).
    UdpPacket* entry(size_t i) @trusted
    {
        return &rxQueue[i];
    }

    /// Removes the oldest queued datagram. Returns false when empty.
    bool pop(out UdpPacket pkt) @trusted
    {
        if (rxCount == 0)
            return false;
        pkt = rxQueue[rxHead];
        rxHead = (rxHead + 1) % rxCap;
        rxCount -= 1;
        return true;
    }

    /// Reads the oldest queued datagram without removing it (MSG_PEEK).
    /// Returns false when empty. [Ticket 8ed5a0d3cc]
    bool peek(out UdpPacket pkt) const @trusted
    {
        if (rxCount == 0)
            return false;
        pkt = rxQueue[rxHead];
        return true;
    }

    /// Returns the length of the oldest queued datagram, or 0 when empty (FIONREAD).
    size_t peekLength() const @trusted
    {
        if (rxCount == 0)
            return 0;
        return rxQueue[rxHead].length;
    }

    /// Number of datagrams waiting in this slot.
    size_t queued() const
    {
        return rxCount;
    }
}

/// Default small socket slot.
alias UdpSocket = UdpSocketT!UDP_RX_QUEUE_LEN;

/// Stateless UDP endpoint over one Ipv4Stack, parameterized by SocketLimits.
struct UdpEndpointT(SocketLimits L = TestLimits)
{
@safe @nogc nothrow:
    static assert(isValidSocketLimits(L));
    enum size_t MAX_SOCKETS = L.maxUdp;
    /// Receive queue depth per socket. Fixed for inline limits.
    enum size_t RX_QUEUE_LEN = L.udpRxQueueLen;

    private UdpSocketT!(RX_QUEUE_LEN, L.externalRings)[MAX_SOCKETS] sockets;
    private ushort nextEphemeral = UDP_EPHEMERAL_FIRST;
    private PolicyState* policy_;
    static if (L.externalRings)
    {
        private UdpPacket* arena_;
        private size_t arenaBytes_;
        private uint ringPkts_ = UDP_RING_PKTS_DEFAULT;
        private bool ringSet_;
    }

    static if (L.externalRings)
    {
        /// Sets the per-socket arena depth before the first bind. Returns
        /// false for an invalid depth or when the arena already exists.
        bool setRingPkts(uint pkts)
        {
            if (!isValidUdpRingPkts(pkts) || pkts > L.udpRxQueueLen || arena_ !is null)
                return false;
            ringPkts_ = pkts;
            ringSet_ = true;
            return true;
        }

        /// Configured per-socket arena depth.
        uint ringPkts() const
        {
            return ringPkts_;
        }

        /// Maps the demand-paged arena once. Pages commit on first write.
        private bool ensureArena() @trusted
        {
            if (arena_ !is null)
                return true;
            // Shards may live in zeroed raw memory without D field initializers.
            if (ringPkts_ == 0)
                ringPkts_ = UDP_RING_PKTS_DEFAULT;
            if (!ringSet_)
            {
                // NETKRAFT_UDP_RING_PKTS: power of 2 in 16..4096. Invalid
                // values keep the default depth.
                if (const(char)* e = getenv("NETKRAFT_UDP_RING_PKTS"))
                {
                    uint v;
                    size_t k;
                    while (e[k] >= '0' && e[k] <= '9' && v < 100000)
                        v = v * 10 + (e[k++] - '0');
                    if (k > 0 && e[k] == 0 && isValidUdpRingPkts(v) && v <= L.udpRxQueueLen)
                        ringPkts_ = v;
                }
                ringSet_ = true;
            }
            enum int PROT_RW = 3;
            enum int MAP_PRIVATE_ANON_NORESERVE = 0x02 | 0x20 | 0x4000;
            immutable size_t bytes = MAX_SOCKETS * cast(size_t) ringPkts_ * UdpPacket.sizeof;
            void* p = mmap(null, bytes, PROT_RW, MAP_PRIVATE_ANON_NORESERVE, -1, 0);
            if (p is cast(void*) -1)
                return false;
            arena_ = cast(UdpPacket*) p;
            arenaBytes_ = bytes;
            foreach (i, ref s; sockets)
            {
                s.rxQueue = arena_ + i * ringPkts_;
                s.rxCap = ringPkts_;
            }
            return true;
        }

        /// Unmaps the arena. All sockets must be closed.
        void releaseArena() @trusted
        {
            if (arena_ is null)
                return;
            munmap(arena_, arenaBytes_);
            arena_ = null;
            arenaBytes_ = 0;
            foreach (ref s; sockets)
            {
                s.rxQueue = null;
                s.rxCap = 0;
                s.rxHead = s.rxCount = 0;
                s.bound = false;
            }
        }
    }

    /// Attaches or detaches shared PolicyState for QUIC DCID and flow control.
    void attachPolicy(PolicyState* policy) @trusted
    {
        policy_ = policy;
    }

    /// Returns attached PolicyState pointer, or null when inactive.
    const(PolicyState)* activePolicy() const
    {
        return policy_;
    }

    /// Encodes a 16-byte authenticated QUIC DCID tag from active policy key.
    bool issueQuicDcid(ClassifyVerdict tier, uint nonce, ulong nowMs, out ubyte[QUIC_DCID_LEN] dcid) const
    {
        if (policy_ is null)
            return false;
        ushort keyId;
        ubyte[16] key;
        if (!policy_.firstActiveKey(nowMs, keyId, key))
            return false;
        return writeQuicDcidTag(dcid[], tier, keyId, nonce, key);
    }

    /// Promotes one UDP peer tuple to tier in the attached PolicyState.
    bool promoteFlow(const ref Ipv4Stack stack, int socketIndex, const ref ubyte[4] peerIp,
            ushort peerPort, ClassifyVerdict tier = ClassifyVerdict.high, ulong expiresMs = 0)
    {
        immutable ushort lport = localPortAt(socketIndex);
        if (policy_ is null || lport == 0)
            return false;
        auto tup = FlowTuple.fromBytes(stack.config.localIp, lport, peerIp, peerPort, IPPROTO_UDP);
        return policy_.promoteFlow(tup, tier, expiresMs);
    }

    /// Bans one UDP peer tuple in the attached PolicyState.
    bool banFlow(const ref Ipv4Stack stack, int socketIndex,
            const ref ubyte[4] peerIp, ushort peerPort, ulong expiresMs = 0)
    {
        immutable ushort lport = localPortAt(socketIndex);
        if (policy_ is null || lport == 0)
            return false;
        auto tup = FlowTuple.fromBytes(stack.config.localIp, lport, peerIp, peerPort, IPPROTO_UDP);
        return policy_.banFlow(tup, expiresMs);
    }

    /// Returns true when `port` is already bound and conflicts with a new
    /// bind having `reusePort`.
    bool isPortInUse(ushort port, bool reusePort = false) const
    {
        if (port == 0)
            return false;
        foreach (ref s; sockets)
        {
            if (s.bound && s.localPort == port)
            {
                if (!reusePort || !s.reusePort)
                    return true;
            }
        }
        return false;
    }

    /// Binds `port`. Port 0 picks an ephemeral port. When `reusePort` is
    /// true, multiple sockets with `reusePort` may share the same port.
    /// Returns the slot index, or -1 on conflict or full table.
    int bind(ushort port, bool reusePort = false)
    {
        int freeIdx = -1;
        foreach (i, ref s; sockets)
            if (!s.bound)
            {
                freeIdx = cast(int) i;
                break;
            }
        if (freeIdx < 0)
            return -1;
        static if (L.externalRings)
            if (!ensureArena())
                return -1;

        ushort chosen = port;
        if (port == 0)
        {
            chosen = pickEphemeral();
            if (chosen == 0)
                return -1;
        }
        else if (isPortInUse(port, reusePort))
            return -1;

        resetSlot(sockets[freeIdx]);
        sockets[freeIdx].bound = true;
        sockets[freeIdx].localPort = chosen;
        sockets[freeIdx].reusePort = reusePort;
        return freeIdx;
    }

    /// Associates a bound slot with a specific IPv4 remote peer.
    void setPeer(int socketIndex, const ref ubyte[4] peerIp, ushort peerPort)
    {
        if (socketIndex < 0 || socketIndex >= MAX_SOCKETS || !sockets[socketIndex].bound)
            return;
        sockets[socketIndex].hasPeer = true;
        sockets[socketIndex].peerIsIpv6 = false;
        sockets[socketIndex].peerIp = peerIp;
        sockets[socketIndex].peerPort = peerPort;
    }

    /// Associates a bound slot with a specific IPv6 remote peer.
    void setPeerV6(int socketIndex, const ref ubyte[16] peerIp6, ushort peerPort)
    {
        if (socketIndex < 0 || socketIndex >= MAX_SOCKETS || !sockets[socketIndex].bound)
            return;
        sockets[socketIndex].hasPeer = true;
        sockets[socketIndex].peerIsIpv6 = true;
        sockets[socketIndex].peerIp6 = peerIp6;
        sockets[socketIndex].peerPort = peerPort;
    }

    /// Clears the remote peer association (connect(AF_UNSPEC)).
    void clearPeer(int socketIndex)
    {
        if (socketIndex < 0 || socketIndex >= MAX_SOCKETS || !sockets[socketIndex].bound)
            return;
        sockets[socketIndex].hasPeer = false;
        sockets[socketIndex].peerIsIpv6 = false;
        sockets[socketIndex].peerIp = [0, 0, 0, 0];
        sockets[socketIndex].peerIp6 = ubyte16Zero;
        sockets[socketIndex].peerPort = 0;
    }

    /// Updates SO_REUSEPORT on a bound slot.
    void setReusePort(int socketIndex, bool on)
    {
        if (socketIndex < 0 || socketIndex >= MAX_SOCKETS || !sockets[socketIndex].bound)
            return;
        sockets[socketIndex].reusePort = on;
    }

    /// Returns a bound connected IPv4 slot matching (localPort, peerIp, peerPort),
    /// or -1 if none matches. Used to latch ICMP errors on connected UDP sockets.
    int findConnected(ushort localPort, const ref ubyte[4] peerIp, ushort peerPort) const
    {
        foreach (i, ref s; sockets)
        {
            if (s.bound && s.localPort == localPort && s.hasPeer && !s.peerIsIpv6
                    && s.peerIp == peerIp && s.peerPort == peerPort)
                return cast(int) i;
        }
        return -1;
    }

    /// Returns a bound connected IPv6 slot matching (localPort, peerIp6, peerPort),
    /// or -1 if none matches.
    int findConnectedV6(ushort localPort, const ref ubyte[16] peerIp6, ushort peerPort) const
    {
        foreach (i, ref s; sockets)
        {
            if (s.bound && s.localPort == localPort && s.hasPeer && s.peerIsIpv6
                    && s.peerIp6 == peerIp6 && s.peerPort == peerPort)
                return cast(int) i;
        }
        return -1;
    }

    /// Selects the receiving slot for an IPv4 datagram: prefers a connected
    /// 4-tuple match, otherwise hashes across SO_REUSEPORT wildcard slots.
    /// Records family, IPV6_V6ONLY, and bound local IP filter for RX demux.
    void setBindFilter(int socketIndex, bool isIpv6, bool v6Only,
            const ref ubyte[4] ip4, const ref ubyte[16] ip6) pure @nogc nothrow
    {
        if (socketIndex < 0 || socketIndex >= MAX_SOCKETS || !sockets[socketIndex].bound)
            return;
        auto s = &sockets[socketIndex];
        s.isIpv6 = isIpv6;
        s.v6Only = v6Only;
        if (isIpv6)
        {
            s.localIp6 = ip6;
            s.localIp = [0, 0, 0, 0];
            s.hasLocalIp = !isZeroIp6(ip6);
        }
        else
        {
            s.localIp = ip4;
            s.localIp6 = ubyte16Zero;
            s.hasLocalIp = !isZeroIp(ip4);
        }
    }

    int selectSocketForRx(ushort dstPort, const ref ubyte[4] srcIp, ushort srcPort,
            const ref ubyte[4] dstIp) const pure
    {
        int[MAX_SOCKETS] exact;
        size_t exactCount = 0;
        int[MAX_SOCKETS] wild;
        size_t wildCount = 0;
        foreach (i, ref s; sockets)
        {
            if (!s.bound || s.localPort != dstPort)
                continue;
            if (s.isIpv6 && s.v6Only)
                continue;
            if (s.hasLocalIp && (s.isIpv6 || s.localIp != dstIp))
                continue;
            if (s.hasPeer)
            {
                if (!s.peerIsIpv6 && s.peerIp == srcIp && s.peerPort == srcPort)
                    return cast(int) i;
                continue;
            }
            if (s.hasLocalIp)
                exact[exactCount++] = cast(int) i;
            else
                wild[wildCount++] = cast(int) i;
        }
        if (exactCount == 1)
            return exact[0];
        if (exactCount > 1)
        {
            uint h = 2166136261u;
            foreach (b; srcIp)
                h = (h ^ b) * 16777619u;
            foreach (b; dstIp)
                h = (h ^ b) * 16777619u;
            h = (h ^ srcPort) * 16777619u;
            h = (h ^ dstPort) * 16777619u;
            return exact[h % exactCount];
        }
        if (wildCount == 0)
            return -1;
        if (wildCount == 1)
            return wild[0];
        uint h = 2166136261u;
        foreach (b; srcIp)
            h = (h ^ b) * 16777619u;
        foreach (b; dstIp)
            h = (h ^ b) * 16777619u;
        h = (h ^ srcPort) * 16777619u;
        h = (h ^ dstPort) * 16777619u;
        return wild[h % wildCount];
    }

    /// Selects the receiving slot for an IPv6 datagram: prefers a connected
    /// 4-tuple match, otherwise hashes across SO_REUSEPORT wildcard slots.
    int selectSocketForRxV6(ushort dstPort, const ref ubyte[16] srcIp6, ushort srcPort,
            const ref ubyte[16] dstIp6) const pure
    {
        int[MAX_SOCKETS] exact;
        size_t exactCount = 0;
        int[MAX_SOCKETS] wild;
        size_t wildCount = 0;
        foreach (i, ref s; sockets)
        {
            if (!s.bound || s.localPort != dstPort || !s.isIpv6)
                continue;
            if (s.hasLocalIp && s.localIp6 != dstIp6)
                continue;
            if (s.hasPeer)
            {
                if (s.peerIsIpv6 && s.peerIp6 == srcIp6 && s.peerPort == srcPort)
                    return cast(int) i;
                continue;
            }
            if (s.hasLocalIp)
                exact[exactCount++] = cast(int) i;
            else
                wild[wildCount++] = cast(int) i;
        }
        if (exactCount == 1)
            return exact[0];
        if (exactCount > 1)
        {
            uint h = 2166136261u;
            foreach (b; srcIp6)
                h = (h ^ b) * 16777619u;
            foreach (b; dstIp6)
                h = (h ^ b) * 16777619u;
            h = (h ^ srcPort) * 16777619u;
            h = (h ^ dstPort) * 16777619u;
            return exact[h % exactCount];
        }
        if (wildCount == 0)
            return -1;
        if (wildCount == 1)
            return wild[0];
        uint h = 2166136261u;
        foreach (b; srcIp6)
            h = (h ^ b) * 16777619u;
        foreach (b; dstIp6)
            h = (h ^ b) * 16777619u;
        h = (h ^ srcPort) * 16777619u;
        h = (h ^ dstPort) * 16777619u;
        return wild[h % wildCount];
    }

    /// Unbinds one slot and clears its queue. Returns false for an
    /// invalid or unbound index.
    bool close(int socketIndex)
    {
        if (socketIndex < 0 || socketIndex >= MAX_SOCKETS)
            return false;
        if (!sockets[socketIndex].bound)
            return false;
        resetSlot(sockets[socketIndex]);
        return true;
    }

    /// Local port of one bound slot. 0 for an invalid or unbound index.
    ushort localPortAt(int socketIndex) const
    {
        if (socketIndex < 0 || socketIndex >= MAX_SOCKETS)
            return 0;
        return sockets[socketIndex].bound ? sockets[socketIndex].localPort : 0;
    }

    /// Slot index bound to `port`, or -1 when no slot matches.
    int boundIndexFor(ushort port) const
    {
        foreach (i, ref s; sockets)
            if (s.bound && s.localPort == port)
                return cast(int) i;
        return -1;
    }

    /// Queued datagrams waiting on one slot. 0 for an invalid index.
    size_t queued(int socketIndex) const
    {
        if (socketIndex < 0 || socketIndex >= MAX_SOCKETS)
            return 0;
        return sockets[socketIndex].queued();
    }

    /// Removes the oldest queued datagram of one slot. Returns false
    /// when the slot is empty or invalid.
    bool pop(int socketIndex, out UdpPacket pkt)
    {
        if (socketIndex < 0 || socketIndex >= MAX_SOCKETS)
            return false;
        if (!sockets[socketIndex].bound)
            return false;
        return sockets[socketIndex].pop(pkt);
    }

    /// Copies the oldest queued datagram without removing it (MSG_PEEK).
    bool peek(int socketIndex, out UdpPacket pkt) const
    {
        if (socketIndex < 0 || socketIndex >= MAX_SOCKETS)
            return false;
        if (!sockets[socketIndex].bound)
            return false;
        return sockets[socketIndex].peek(pkt);
    }

    /// Length of the next queued datagram on one slot, or 0 when empty (FIONREAD).
    size_t peekLength(int socketIndex) const
    {
        if (socketIndex < 0 || socketIndex >= MAX_SOCKETS)
            return 0;
        if (!sockets[socketIndex].bound)
            return 0;
        return sockets[socketIndex].peekLength();
    }

    /// One send from a bound slot. Builds the UDP header, fills the
    /// pseudo-header checksum, and hands the datagram to
    /// Ipv4Stack.sendPacket. Returns false on a bad slot, an oversized
    /// payload, or a sendPacket refusal (no route, over MTU, or
    /// arpPending true while an ARP request was written).
    bool send(ref Ipv4Stack stack, int socketIndex, const ref ubyte[4] dstIp,
            ushort dstPort, const(ubyte)[] payload, ulong nowMs,
            ubyte[] txFrameBuf, out size_t txLen, out bool arpPending,
            const ubyte tos = 0, const ubyte ttl = 0, const bool bypassPmtu = false)
    {
        txLen = 0;
        arpPending = false;
        if (socketIndex < 0 || socketIndex >= MAX_SOCKETS)
            return false;
        if (!sockets[socketIndex].bound)
            return false;
        if (payload.length > UDP_MAX_DATAGRAM)
            return false;

        size_t udpLen = UDP_HLEN + payload.length;
        ubyte[UDP_HLEN + UDP_MAX_DATAGRAM] buf;

        UdpHeader udp;
        udp.srcPort(sockets[socketIndex].localPort);
        udp.dstPort(dstPort);
        udp.length(cast(ushort) udpLen);
        udp.checksum(0);

        auto outSlice = MutPacketSlice(buf[0 .. udpLen]);
        if (!writeUdpHeader(outSlice, udp))
            return false;
        if (!outSlice.writeBytes(payload))
            return false;

        if (stack.config.txChecksumOffload)
        {
            // Ticket f68a61f8b4: the negotiated device completes this
            // checksum. Write the pseudo-header seed with the
            // datagram length term; the submit path sets the netbuf
            // partial-checksum metadata so the device finishes the
            // datagram checksum. The device does not add the length.
            writeU16BE(buf[6 .. 8], partialChecksumSeed(stack.config.localIp,
                    dstIp, IPPROTO_UDP, cast(ushort) udpLen));
        }
        else
        {
            ushort csum = udpChecksum(stack.config.localIp, dstIp, buf[0 .. udpLen]);
            writeU16BE(buf[6 .. 8], csum);
        }

        return stack.sendPacket(dstIp, IPPROTO_UDP, buf[0 .. udpLen], nowMs,
                txFrameBuf, txLen, arpPending, false, tos, ttl, bypassPmtu);
    }

    /// Wildcard send: binds a fresh ephemeral slot, then sends. The
    /// slot stays open so a reply demultiplexes back to it. Reports
    /// the slot in socketIndex even on failure to send.
    bool sendWildcard(ref Ipv4Stack stack, const ref ubyte[4] dstIp, ushort dstPort,
            const(ubyte)[] payload, ulong nowMs, ubyte[] txFrameBuf,
            out size_t txLen, out bool arpPending, out int socketIndex)
    {
        socketIndex = bind(0);
        txLen = 0;
        arpPending = false;
        if (socketIndex < 0)
            return false;
        return send(stack, socketIndex, dstIp, dstPort, payload, nowMs,
                txFrameBuf, txLen, arpPending);
    }

    /// Consumes one Ipv4DispatchResult from Ipv4Stack.receiveFrame.
    /// Returns an ignored result for any other event.
    UdpRxResult receive(ref Ipv4Stack stack, const(ubyte)[] rxFrame,
            const ref Ipv4DispatchResult dres, ulong nowMs, ubyte[] txFrameBuf)
    {
        UdpRxResult res;
        res.socketIndex = -1;
        if (dres.event != Ipv4RxEvent.deliverUdp)
        {
            res.action = UdpRxAction.ignored;
            return res;
        }

        Ipv4Header ipHdr = dres.ipHdr;
        size_t totalLen = ipHdr.totalLength();
        if (rxFrame.length < ETH_HLEN + totalLen)
        {
            res.action = UdpRxAction.badLength;
            return res;
        }
        const(ubyte)[] ipPacket = rxFrame[ETH_HLEN .. ETH_HLEN + totalLen];
        return receiveDatagramImpl(stack, ipHdr, ipPacket, dres.payload,
                rxFrame[0 .. ETH_HLEN + totalLen], nowMs, txFrameBuf, dres.hwCsumValid);
    }

    /// Verifies, demultiplexes, and queues one UDP datagram taken from
    /// a validated IPv4 packet. ipPacket carries the full original IP
    /// packet so a closed-port reply can quote it.
    UdpRxResult receiveDatagram(ref Ipv4Stack stack, const ref Ipv4Header ipHdr,
            const(ubyte)[] ipPacket, const(ubyte)[] datagram, ulong nowMs, ubyte[] txFrameBuf)
    {
        return receiveDatagramImpl(stack, ipHdr, ipPacket, datagram, null, nowMs, txFrameBuf);
    }

    private UdpRxResult receiveDatagramImpl(ref Ipv4Stack stack, const ref Ipv4Header ipHdr,
            const(ubyte)[] ipPacket, const(ubyte)[] datagram, const(ubyte)[] rxFrame,
            ulong nowMs, ubyte[] txFrameBuf, const bool hwCsumValid = false)
    {
        UdpRxResult res;
        res.socketIndex = -1;

        UdpHeader udp;
        auto dSlice = PacketSlice(datagram);
        if (!parseUdpHeader(dSlice, udp) || !udp.isValid())
        {
            res.action = UdpRxAction.badLength;
            return res;
        }

        size_t udpLen = udp.length();
        if (udpLen > datagram.length)
        {
            res.action = UdpRxAction.badLength;
            return res;
        }
        const(ubyte)[] payload = datagram[UDP_HLEN .. udpLen];
        if (payload.length > UDP_MAX_DATAGRAM)
        {
            res.action = UdpRxAction.badLength;
            return res;
        }

        // RFC 768: a zero checksum means the sender skipped the
        // checksum. On IPv4 that is legal, so accept it unverified.
        // A nonzero checksum must verify or the datagram is dropped.
        // A hardware-validated frame already passed the device L4
        // check, so the software verify is skipped (ticket f68a61f8b4).
        if (udp.checksum() != 0 && !hwCsumValid && transportChecksum(ipHdr.srcAddr,
                ipHdr.dstAddr, IPPROTO_UDP, datagram[0 .. udpLen]) != 0)
        {
            res.action = UdpRxAction.badChecksum;
            return res;
        }

        if (policy_ !is null && policy_.quicEnabled && policy_.loadLevel >= 2
                && (policy_.quicPort == 0 || udp.dstPort() == policy_.quicPort)
                && payload.length >= 7 && (payload[0] & 0xF0) == 0xC0)
        {
            uint qVer;
            const(ubyte)[] origDcid;
            const(ubyte)[] clientScid;
            const(ubyte)[] rTok;
            if (!parseQuicInitialPrefix(payload, qVer, origDcid, clientScid, rTok))
            {
                res.action = UdpRxAction.badLength;
                return res;
            }
            auto tup = FlowTuple.fromBytes(ipHdr.dstAddr, udp.dstPort(),
                    ipHdr.srcAddr, udp.srcPort(), IPPROTO_UDP);
            if (!(rTok.length == QUIC_RETRY_TOKEN_LEN
                    && verifyQuicRetryToken(*policy_, tup, origDcid, rTok, nowMs)))
            {
                res.action = UdpRxAction.quicRetry;
                if (rxFrame.length >= ETH_HLEN + IPV4_HLEN_MIN + UDP_HLEN + 7)
                {
                    immutable size_t rLen = buildStatelessQuicRetryFrame(*policy_,
                            rxFrame, nowMs, txFrameBuf);
                    if (rLen > 0)
                    {
                        res.quicRetryTx = true;
                        res.txLen = rLen;
                    }
                }
                return res;
            }
        }

        int idx = selectSocketForRx(udp.dstPort(), ipHdr.srcAddr, udp.srcPort(), ipHdr.dstAddr);
        if (idx >= 0)
        {
            if (!push(idx, ipHdr.srcAddr, udp.srcPort(), payload, ipHdr.dstAddr, ipHdr.dscpEcn, ipHdr.ttl))
            {
                res.action = UdpRxAction.queueFull;
                return res;
            }
            res.action = UdpRxAction.delivered;
            res.socketIndex = idx;
            return res;
        }

        res.action = UdpRxAction.noPort;

        // RFC 1122: reply only to a unicast original datagram that
        // came from a valid unicast source.
        bool srcOk = !isZeroIp(ipHdr.srcAddr)
            && !isMulticastIp(ipHdr.srcAddr) && !isBroadcastIp(ipHdr.srcAddr);
        bool dstLocalUnicast = ipHdr.dstAddr == stack.config.localIp;
        if (srcOk && dstLocalUnicast)
        {
            size_t txLen;
            if (stack.buildPortUnreachable(ipHdr, ipPacket, nowMs, txFrameBuf, txLen))
            {
                res.icmpTx = true;
                res.txLen = txLen;
            }
        }
        return res;
    }

    /// Sends one UDP datagram over IPv6 from a bound slot (`Ticket 697ed8dc39`).
    bool sendV6(ref Ipv6Stack stack, int socketIndex, const ref ubyte[16] dstIp,
            ushort dstPort, const(ubyte)[] payload, ulong nowMs,
            ubyte[] txFrameBuf, out size_t txLen, out bool ndpPending,
            const ubyte tos = 0, const ubyte hopLimit = 0, const bool bypassPmtu = false)
    {
        txLen = 0;
        ndpPending = false;
        immutable ushort srcPort = localPortAt(socketIndex);
        if (srcPort == 0 || payload.length > UDP_MAX_DATAGRAM - 20)
            return false;

        ubyte[16] srcIp;
        if (!stack.addrs.selectSource(dstIp, srcIp))
            return false;

        immutable size_t udpLen = UDP_HLEN + payload.length;
        ubyte[UDP_HLEN + UDP_MAX_DATAGRAM] udpBuf;
        UdpHeader hdr;
        hdr.srcPort = srcPort;
        hdr.dstPort = dstPort;
        hdr.length = cast(ushort) udpLen;
        hdr.checksum = 0;

        auto m = MutPacketSlice(udpBuf[0 .. udpLen]);
        if (!writeUdpHeader(m, hdr))
            return false;
        if (payload.length > 0 && !m.writeBytes(payload))
            return false;

        ushort csum = stack.config.txChecksumOffload
            ? ipv6PartialChecksumSeed(srcIp, dstIp, IPPROTO_UDP, cast(uint) udpLen)
            : udpv6Checksum(srcIp, dstIp, udpBuf[0 .. udpLen]);
        writeU16BE(udpBuf[6 .. 8], csum);

        return stack.sendPacket(dstIp, IPPROTO_UDP, udpBuf[0 .. udpLen], nowMs,
            txFrameBuf, txLen, ndpPending, false, tos, hopLimit, bypassPmtu);
    }

    /// Delivers an IPv6 UDP datagram from `Ipv6Stack.receiveFrame` (`Ticket 697ed8dc39`).
    /// Enforces RFC 8200 §8.1 mandatory non-zero UDP checksum.
    UdpRxResult receiveV6(ref Ipv6Stack stack, const ref Ipv6DispatchResult disp,
            const(ubyte)[] rxFrame, ulong nowMs, ubyte[] txFrameBuf)
    {
        UdpRxResult res;
        res.socketIndex = -1;
        if (disp.event != Ipv6RxEvent.deliverUdp)
            return res;

        auto slice = PacketSlice(disp.payload);
        UdpHeader udp;
        if (!parseUdpHeader(slice, udp) || !udp.isValid())
        {
            res.action = UdpRxAction.badLength;
            return res;
        }
        immutable ushort udpLen = udp.length();
        if (udpLen > disp.payload.length)
        {
            res.action = UdpRxAction.badLength;
            return res;
        }
        // RFC 8200 §8.1: zero UDP checksum over IPv6 MUST be discarded.
        if (udp.checksum() == 0)
        {
            res.action = UdpRxAction.badChecksum;
            return res;
        }
        if (!disp.hwCsumValid
                && ipv6TransportChecksum(disp.ipHdr.srcAddr, disp.ipHdr.dstAddr,
                    IPPROTO_UDP, disp.payload[0 .. udpLen]) != 0)
        {
            res.action = UdpRxAction.badChecksum;
            return res;
        }

        immutable int idx = selectSocketForRxV6(udp.dstPort(), disp.ipHdr.srcAddr,
                udp.srcPort(), disp.ipHdr.dstAddr);
        if (idx >= 0)
        {
            const(ubyte)[] appData = disp.payload[UDP_HLEN .. udpLen];
            if (appData.length > UDP_MAX_DATAGRAM)
            {
                res.action = UdpRxAction.badLength;
                return res;
            }
            if (!pushV6(idx, disp.ipHdr.srcAddr, udp.srcPort(), appData,
                    disp.ipHdr.dstAddr, disp.ipHdr.trafficClass(), disp.ipHdr.hopLimit))
            {
                res.action = UdpRxAction.queueFull;
                res.socketIndex = idx;
                return res;
            }
            res.action = UdpRxAction.delivered;
            res.socketIndex = idx;
            return res;
        }

        res.action = UdpRxAction.noPort;
        if (!isZeroIp6(disp.ipHdr.srcAddr) && !isMulticastIp6(disp.ipHdr.srcAddr)
                && !isMulticastIp6(disp.ipHdr.dstAddr)
                && rxFrame.length >= ETH_HLEN + IPV6_HLEN)
        {
            ubyte[6] peerMac = rxFrame[6 .. 12];
            size_t errLen = stack.buildPortUnreachable(peerMac, disp.ipHdr,
                rxFrame[ETH_HLEN .. $], txFrameBuf);
            if (errLen > 0)
            {
                res.icmpTx = true;
                res.txLen = errLen;
            }
        }
        return res;
    }

    private static void resetSlot(ref UdpSocketT!(RX_QUEUE_LEN, L.externalRings) s) pure @nogc nothrow
    {
        s.bound = false;
        s.localPort = 0;
        s.reusePort = false;
        s.isIpv6 = false;
        s.v6Only = false;
        s.hasLocalIp = false;
        s.localIp = [0, 0, 0, 0];
        s.localIp6 = ubyte16Zero;
        s.hasPeer = false;
        s.peerIsIpv6 = false;
        s.peerIp = [0, 0, 0, 0];
        s.peerIp6 = ubyte16Zero;
        s.peerPort = 0;
        s.rxHead = 0;
        s.rxCount = 0;
    }

    private bool push(int idx, const ref ubyte[4] srcIp, ushort srcPort, const(ubyte)[] payload,
            const ref ubyte[4] dstIp = ubyte4Zero, ubyte tos = 0, ubyte ttl = 0)
    {
        auto s = &sockets[idx];
        if (s.rxCount >= s.rxCap)
            return false;
        size_t tail = (s.rxHead + s.rxCount) % s.rxCap;
        UdpPacket* e = s.entry(tail);
        e.isIpv6 = false;
        e.srcIp = srcIp;
        e.dstIp = dstIp;
        e.tos = tos;
        e.ttl = ttl;
        e.srcPort = srcPort;
        e.length = payload.length;
        e.data[0 .. payload.length] = payload[];
        s.rxCount += 1;
        return true;
    }

    private bool pushV6(int idx, const ref ubyte[16] srcIp6, ushort srcPort, const(ubyte)[] payload,
            const ref ubyte[16] dstIp6 = ubyte16Zero, ubyte tos = 0, ubyte ttl = 0)
    {
        auto s = &sockets[idx];
        if (s.rxCount >= s.rxCap)
            return false;
        size_t tail = (s.rxHead + s.rxCount) % s.rxCap;
        UdpPacket* e = s.entry(tail);
        e.isIpv6 = true;
        e.srcIp6 = srcIp6;
        e.dstIp6 = dstIp6;
        e.tos = tos;
        e.ttl = ttl;
        e.srcPort = srcPort;
        e.length = payload.length;
        e.data[0 .. payload.length] = payload[];
        s.rxCount += 1;
        return true;
    }

    private ushort pickEphemeral()
    {
        enum size_t RANGE = UDP_EPHEMERAL_LAST - UDP_EPHEMERAL_FIRST + 1;
        foreach (step; 0 .. RANGE)
        {
            ushort port = nextEphemeral;
            if (port < UDP_EPHEMERAL_FIRST) // zeroed raw shard memory
                port = UDP_EPHEMERAL_FIRST;
            nextEphemeral = port == UDP_EPHEMERAL_LAST ? UDP_EPHEMERAL_FIRST : cast(ushort)(port + 1);
            bool inUse = false;
            foreach (ref s; sockets)
                if (s.bound && s.localPort == port)
                    inUse = true;
            if (!inUse)
                return port;
        }
        return 0;
    }
}

/// Default UDP endpoint using TestLimits.
alias UdpEndpoint = UdpEndpointT!TestLimits;

private static immutable ubyte[4] ubyte4Zero;
private static immutable ubyte[16] ubyte16Zero;

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

/// Builds one Ethernet/IPv4/UDP test frame. Returns the frame length,
/// or 0 when the buffer is too small. withChecksum false writes a zero
/// UDP checksum field.
private size_t makeUdpFrame(const ref ubyte[6] dstMac, const ref ubyte[6] srcMac,
        const ref ubyte[4] srcIp, const ref ubyte[4] dstIp, ushort srcPort,
        ushort dstPort, const(ubyte)[] payload, bool withChecksum, ubyte[] frame)
{
    import netkraft.net.wire.checksum : internetChecksum;
    import netkraft.net.wire.headers : ETH_P_IP, IPV4_HLEN_MIN, EthHeader,
        Ipv4Header, writeEthHeader, writeIpv4Header;

    size_t udpLen = UDP_HLEN + payload.length;
    size_t totalLen = IPV4_HLEN_MIN + udpLen;
    size_t frameLen = ETH_HLEN + totalLen;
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

    UdpHeader udp;
    udp.srcPort(srcPort);
    udp.dstPort(dstPort);
    udp.length(cast(ushort) udpLen);
    udp.checksum(0);

    auto frameOut = MutPacketSlice(frame[0 .. frameLen]);
    if (!writeEthHeader(frameOut, eth))
        return 0;
    if (!writeIpv4Header(frameOut, ip))
        return 0;
    size_t udpStart = ETH_HLEN + IPV4_HLEN_MIN;
    auto udpSlice = MutPacketSlice(frame[udpStart .. udpStart + udpLen]);
    if (!writeUdpHeader(udpSlice, udp))
        return 0;
    if (!udpSlice.writeBytes(payload))
        return 0;

    if (withChecksum)
    {
        ushort csum = udpChecksum(srcIp, dstIp, frame[udpStart .. udpStart + udpLen]);
        writeU16BE(frame[udpStart + 6 .. udpStart + 8], csum);
    }

    ushort ipCsum = internetChecksum(frame[ETH_HLEN .. ETH_HLEN + IPV4_HLEN_MIN]);
    writeU16BE(frame[ETH_HLEN + 10 .. ETH_HLEN + 12], ipCsum);
    return frameLen;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

@("UDPv6 sendV6/receiveV6 round-trip, zero-checksum drop, and ICMPv6 Port Unreachable")
unittest
{
    import netkraft.net.ipv6.dispatch : Ipv6Config;

    Ipv6Config ca;
    ca.localIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    ca.localMac = [0x02, 0, 0, 0, 0, 0x0A];
    Ipv6Config cb;
    cb.localIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    cb.localMac = [0x02, 0, 0, 0, 0, 0x0B];

    Ipv6Stack sa, sb;
    assert(sa.init(ca) && sb.init(cb));
    sa.ndp.insertStatic(cb.localIp, cb.localMac, 0);
    sb.ndp.insertStatic(ca.localIp, ca.localMac, 0);

    UdpEndpoint ua, ub;
    int sA = ua.bind(4000);
    int sB = ub.bind(5000);
    assert(sA >= 0 && sB >= 0);
    ubyte[4] z4;
    ubyte[16] z6;
    ua.setBindFilter(sA, true, false, z4, z6);
    ub.setBindFilter(sB, true, false, z4, z6);

    ubyte[1518] frame;
    ubyte[1518] reply;
    size_t txLen;
    bool pending;
    immutable ubyte[5] msg = ['h', 'e', 'l', 'l', 'o'];

    assert(ua.sendV6(sa, sA, cb.localIp, 5000, msg[], 100, frame[], txLen, pending));
    assert(!pending && txLen > 0);

    auto disp = sb.receiveFrame(frame[0 .. txLen], 110, reply[]);
    auto rx = ub.receiveV6(sb, disp, frame[0 .. txLen], 110, reply[]);
    assert(rx.action == UdpRxAction.delivered && rx.socketIndex == sB);

    UdpPacket pkt;
    assert(ub.pop(sB, pkt));
    assert(pkt.isIpv6 && pkt.srcIp6 == ca.localIp && pkt.srcPort == 4000);
    assert(pkt.data[0 .. pkt.length] == msg[]);

    // Zero UDPv6 checksum must be rejected (RFC 8200 §8.1)
    frame[ETH_HLEN + IPV6_HLEN + 6] = 0;
    frame[ETH_HLEN + IPV6_HLEN + 7] = 0;
    auto disp0 = sb.receiveFrame(frame[0 .. txLen], 120, reply[]);
    auto rx0 = ub.receiveV6(sb, disp0, frame[0 .. txLen], 120, reply[]);
    assert(rx0.action == UdpRxAction.badChecksum);

    // Closed port emits ICMPv6 Port Unreachable
    assert(ua.sendV6(sa, sA, cb.localIp, 9999, msg[], 130, frame[], txLen, pending));
    auto dispClosed = sb.receiveFrame(frame[0 .. txLen], 140, reply[]);
    auto rxClosed = ub.receiveV6(sb, dispClosed, frame[0 .. txLen], 140, reply[]);
    assert(rxClosed.action == UdpRxAction.noPort && rxClosed.icmpTx && rxClosed.txLen > 0);
}

@("bind table: explicit bind, duplicate fails, close frees a slot, full table fails")
unittest
{
    UdpEndpoint udp;
    int a = udp.bind(53);
    assert(a >= 0);
    assert(udp.boundIndexFor(53) == a);
    assert(udp.bind(53) == -1); // duplicate port
    assert(udp.close(a));
    assert(udp.close(a) == false);
    assert(udp.boundIndexFor(53) == -1);

    int[UDP_MAX_SOCKETS] slots;
    foreach (i; 0 .. UDP_MAX_SOCKETS)
    {
        slots[i] = udp.bind(cast(ushort)(1000 + i));
        assert(slots[i] == i);
    }
    assert(udp.bind(2000) == -1); // table full
    assert(udp.close(slots[3]));
    assert(udp.bind(2000) == 3); // slot reused
}

@("ephemeral bind picks fresh ports from the private-use range")
unittest
{
    UdpEndpoint udp;
    int a = udp.bind(0);
    assert(a >= 0);
    ushort pa = udp.localPortAt(a);
    assert(pa >= UDP_EPHEMERAL_FIRST && pa <= UDP_EPHEMERAL_LAST);
    assert(udp.localPortAt(-1) == 0);

    int b = udp.bind(0);
    ushort pb = udp.localPortAt(b);
    assert(b >= 0 && b != a && pb != pa && pb == pa + 1);

    // The counter moves forward, so a rebound slot skips the freed
    // port instead of handing it out twice in a row.
    assert(udp.close(a));
    int c = udp.bind(0);
    ushort pc = udp.localPortAt(c);
    assert(pc != pa && pc > pb);

    // Port 0 never names a slot.
    assert(udp.boundIndexFor(0) == -1);
}

@("RFC 1071 example buffer and a hand-computed UDP checksum vector")
unittest
{
    import netkraft.net.wire.checksum : internetChecksum, verifyChecksum;

    // RFC 1071 section 3 example buffer. Hand sum: words 0x0001 +
    // 0xf203 + 0xf4f5 + 0xf6f7 = 0x1ddf2, fold = 0xddf2, complement
    // = 0x220d.
    static immutable ubyte[8] rfc1071 = [
        0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7
    ];
    assert(internetChecksum(rfc1071[]) == 0x220D);
    ubyte[10] withCsum;
    withCsum[0 .. 8] = rfc1071[];
    withCsum[8] = 0x22;
    withCsum[9] = 0x0D;
    assert(verifyChecksum(withCsum[])); // data plus appended checksum

    // UDP vector, hand computed:
    // src 192.168.0.1:1024, dst 192.168.0.199:53, payload "ECHO".
    // Pseudo sum: 0xC0A8 + 0x0001 + 0xC0A8 + 0x00C7 + 17 + 12
    //           = 0x18235.
    // Datagram words with zero checksum field: 0x0400 + 0x0035 +
    // 0x000C + 0x0000 + 0x4543 + 0x484F = 0x91D3.
    // Total 0x21408 folds to 0x140A. Complement = 0xEBF5.
    static immutable ubyte[4] srcIp = [192, 168, 0, 1];
    static immutable ubyte[4] dstIp = [192, 168, 0, 199];
    ubyte[12] seg = [
        0x04, 0x00, // src port 1024
        0x00, 0x35, // dst port 53
        0x00, 0x0C, // length 12
        0x00, 0x00, // checksum field
        'E', 'C', 'H', 'O',
    ];
    assert(udpChecksum(srcIp, dstIp, seg[]) == 0xEBF5);

    seg[6] = 0xEB;
    seg[7] = 0xF5;
    assert(transportChecksum(srcIp, dstIp, 17, seg[]) == 0);

    // RFC 768: a computed checksum of zero is transmitted as 0xFFFF.
    // A datagram that already carries its correct checksum re-checks
    // to zero, so udpChecksum must map that result to 0xFFFF.
    assert(udpChecksum(srcIp, dstIp, seg[]) == 0xFFFF);

    seg[8] = 'e'; // corrupt one payload byte
    assert(transportChecksum(srcIp, dstIp, 17, seg[]) != 0);
}

@("checksums complement to zero: RFC 1071 property case")
unittest
{
    import netkraft.net.wire.checksum : internetChecksum;

    // Words 0xffff + 0xffff sum to 0x1fffe, fold to 0xffff, and the
    // complement is zero. internetChecksum must return zero here.
    static immutable ubyte[4] allOnes = [0xFF, 0xFF, 0xFF, 0xFF];
    assert(internetChecksum(allOnes[]) == 0);
}

private struct UdpTestEnv
{
@safe @nogc nothrow:
    Ipv4Stack stack;
    UdpEndpoint udp;
    static immutable ubyte[4] localIp = [10, 0, 2, 15];
    static immutable ubyte[4] peerIp = [10, 0, 2, 2];
    static immutable ubyte[6] localMac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    static immutable ubyte[6] peerMac = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];

    bool setup()
    {
        Ipv4Config cfg;
        cfg.localIp = localIp;
        cfg.netmask = [255, 255, 255, 0];
        cfg.gateway = [10, 0, 2, 2];
        cfg.localMac = localMac;
        if (!stack.init(cfg))
            return false;
        stack.arp.update(peerIp, peerMac, 1);
        return true;
    }
}

@("receive delivers a verified datagram to the socket bound to its port")
unittest
{
    UdpTestEnv env;
    assert(env.setup());
    int srv = env.udp.bind(7);
    assert(srv >= 0);

    static immutable ubyte[4] payload = ['d', 'a', 't', 'a'];
    ubyte[1514] frame;
    size_t n = makeUdpFrame(env.localMac, env.peerMac, env.peerIp, env.localIp,
            1234, 7, payload[], true, frame[]);
    assert(n > 0);

    ubyte[1514] txBuf;
    auto dres = env.stack.receiveFrame(frame[0 .. n], 10, txBuf[]);
    assert(dres.event == Ipv4RxEvent.deliverUdp);
    auto res = env.udp.receive(env.stack, frame[0 .. n], dres, 10, txBuf[]);
    assert(res.action == UdpRxAction.delivered);
    assert(res.socketIndex == srv);
    assert(!res.icmpTx);

    UdpPacket pkt;
    assert(env.udp.pop(srv, pkt));
    assert(pkt.srcIp == env.peerIp);
    assert(pkt.srcPort == 1234);
    assert(pkt.length == 4);
    assert(pkt.data[0 .. 4] == payload[]);
    assert(!env.udp.pop(srv, pkt));
}

@("a zero checksum datagram is accepted unverified on IPv4")
unittest
{
    UdpTestEnv env;
    assert(env.setup());
    int srv = env.udp.bind(7);

    static immutable ubyte[2] payload = ['h', 'i'];
    ubyte[1514] frame;
    size_t n = makeUdpFrame(env.localMac, env.peerMac, env.peerIp, env.localIp,
            5060, 7, payload[], false, frame[]);
    assert(n > 0);

    ubyte[1514] txBuf;
    auto dres = env.stack.receiveFrame(frame[0 .. n], 10, txBuf[]);
    auto res = env.udp.receive(env.stack, frame[0 .. n], dres, 10, txBuf[]);
    assert(res.action == UdpRxAction.delivered);
    assert(env.udp.queued(srv) == 1);
}

@("a bad nonzero checksum drops the datagram silently")
unittest
{
    UdpTestEnv env;
    assert(env.setup());
    int srv = env.udp.bind(7);

    static immutable ubyte[4] payload = ['d', 'a', 't', 'a'];
    ubyte[1514] frame;
    size_t n = makeUdpFrame(env.localMac, env.peerMac, env.peerIp, env.localIp,
            1234, 7, payload[], true, frame[]);
    frame[n - 1] ^= 0xFF; // corrupt the last payload byte

    ubyte[1514] txBuf;
    auto dres = env.stack.receiveFrame(frame[0 .. n], 10, txBuf[]);
    auto res = env.udp.receive(env.stack, frame[0 .. n], dres, 10, txBuf[]);
    assert(res.action == UdpRxAction.badChecksum);
    assert(env.udp.queued(srv) == 0);
    assert(!res.icmpTx); // RFC 768: drop, never reply
}

@("UDP length beyond the IPv4 payload is dropped as malformed")
unittest
{
    UdpTestEnv env;
    assert(env.setup());
    env.udp.bind(7);

    static immutable ubyte[1] oneByte = ['x'];
    ubyte[1514] frame;
    size_t n = makeUdpFrame(env.localMac, env.peerMac, env.peerIp, env.localIp,
            1234, 7, oneByte[], true, frame[]);
    // Claim a UDP length of 8 + 100 while the IPv4 payload is 9 bytes.
    frame[ETH_HLEN + 20 + 4] = 0x00;
    frame[ETH_HLEN + 20 + 5] = 8 + 100;

    ubyte[1514] txBuf;
    auto dres = env.stack.receiveFrame(frame[0 .. n], 10, txBuf[]);
    auto res = env.udp.receive(env.stack, frame[0 .. n], dres, 10, txBuf[]);
    assert(res.action == UdpRxAction.badLength);
    assert(!res.icmpTx);
}

@("a closed unicast port drops the datagram and sends ICMP Port Unreachable")
unittest
{
    UdpTestEnv env;
    assert(env.setup());

    static immutable ubyte[4] payload = ['x', 'y', 'z', 'w'];
    ubyte[1514] frame;
    size_t n = makeUdpFrame(env.localMac, env.peerMac, env.peerIp, env.localIp,
            1234, 9999, payload[], true, frame[]);

    ubyte[1514] txBuf;
    auto dres = env.stack.receiveFrame(frame[0 .. n], 10, txBuf[]);
    auto res = env.udp.receive(env.stack, frame[0 .. n], dres, 10, txBuf[]);
    assert(res.action == UdpRxAction.noPort);
    assert(res.icmpTx);
    assert(res.txLen == ETH_HLEN + 20 + 8 + 20 + 8); // ICMP quotes IP hdr + 8 bytes

    // Reply frame checks: destined to the peer, protocol ICMP, type 3 code 3.
    assert(txBuf[0 .. 6] == env.peerMac);
    import netkraft.net.wire.checksum : verifyChecksum;

    assert(verifyChecksum(txBuf[ETH_HLEN .. ETH_HLEN + 20]));
    assert(txBuf[ETH_HLEN + 9] == 1); // protocol ICMP
    assert(txBuf[ETH_HLEN + 20] == 3); // Destination Unreachable
    assert(txBuf[ETH_HLEN + 21] == 3); // Port Unreachable
    assert(verifyChecksum(txBuf[ETH_HLEN + 20 .. res.txLen]));
}

@("a closed-port broadcast datagram sends no ICMP error")
unittest
{
    UdpTestEnv env;
    assert(env.setup());

    static immutable ubyte[2] payload = ['b', 'c'];
    ubyte[1514] frame;
    static immutable ubyte[4] bcast = [255, 255, 255, 255];
    size_t n = makeUdpFrame(env.localMac, env.peerMac, env.peerIp, bcast, 1234,
            9999, payload[], true, frame[]);

    ubyte[1514] txBuf;
    auto dres = env.stack.receiveFrame(frame[0 .. n], 10, txBuf[]);
    assert(dres.event == Ipv4RxEvent.deliverUdp);
    auto res = env.udp.receive(env.stack, frame[0 .. n], dres, 10, txBuf[]);
    assert(res.action == UdpRxAction.noPort);
    assert(!res.icmpTx); // RFC 1122: no ICMP error for broadcast
    assert(res.txLen == 0);
}

@("a full receive queue reports queueFull and keeps queued datagrams")
unittest
{
    UdpTestEnv env;
    assert(env.setup());
    int srv = env.udp.bind(7);

    static immutable ubyte[1] payload = ['p'];
    ubyte[1514] frame;
    size_t n = makeUdpFrame(env.localMac, env.peerMac, env.peerIp, env.localIp,
            1234, 7, payload[], true, frame[]);

    ubyte[1514] txBuf;
    foreach (i; 0 .. UDP_RX_QUEUE_LEN)
    {
        auto dres = env.stack.receiveFrame(frame[0 .. n], 10 + i, txBuf[]);
        auto res = env.udp.receive(env.stack, frame[0 .. n], dres, 10 + i, txBuf[]);
        assert(res.action == UdpRxAction.delivered);
    }
    auto dres = env.stack.receiveFrame(frame[0 .. n], 20, txBuf[]);
    auto res = env.udp.receive(env.stack, frame[0 .. n], dres, 20, txBuf[]);
    assert(res.action == UdpRxAction.queueFull);
    assert(env.udp.queued(srv) == UDP_RX_QUEUE_LEN);
}

@("queued datagram keeps destination address, TOS, and TTL metadata")
unittest
{
    UdpTestEnv env;
    assert(env.setup());
    int srv = env.udp.bind(7);
    static immutable ubyte[1] payload = ['p'];
    ubyte[1514] frame;
    size_t n = makeUdpFrame(env.localMac, env.peerMac, env.peerIp, env.localIp,
            1234, 7, payload[], true, frame[]);
    ubyte[1514] txBuf;
    auto dres = env.stack.receiveFrame(frame[0 .. n], 10, txBuf[]);
    auto res = env.udp.receive(env.stack, frame[0 .. n], dres, 10, txBuf[]);
    assert(res.action == UdpRxAction.delivered);
    UdpPacket pkt;
    assert(env.udp.pop(srv, pkt));
    assert(pkt.dstIp == env.localIp);
    assert(pkt.ttl == dres.ipHdr.ttl && pkt.ttl != 0);
    assert(pkt.tos == dres.ipHdr.dscpEcn);
}

@("ScaleLimits arena queues a burst far above the 4-packet inline limit")
unittest
{
    static UdpEndpointT!ScaleLimits scaleUdp;
    UdpTestEnv env;
    assert(env.setup());
    assert(scaleUdp.setRingPkts(64));
    assert(!scaleUdp.setRingPkts(100)); // not a power of 2
    int srv = scaleUdp.bind(7);
    assert(srv >= 0);
    assert(!scaleUdp.setRingPkts(32)); // arena already mapped

    static immutable ubyte[1] payload = ['p'];
    ubyte[1514] frame;
    size_t n = makeUdpFrame(env.localMac, env.peerMac, env.peerIp, env.localIp,
            1234, 7, payload[], true, frame[]);
    ubyte[1514] txBuf;
    foreach (i; 0 .. 64)
    {
        auto dres = env.stack.receiveFrame(frame[0 .. n], 10 + i, txBuf[]);
        auto res = scaleUdp.receive(env.stack, frame[0 .. n], dres, 10 + i, txBuf[]);
        assert(res.action == UdpRxAction.delivered);
    }
    auto dres = env.stack.receiveFrame(frame[0 .. n], 90, txBuf[]);
    auto res = scaleUdp.receive(env.stack, frame[0 .. n], dres, 90, txBuf[]);
    assert(res.action == UdpRxAction.queueFull);
    assert(scaleUdp.queued(srv) == 64);
    UdpPacket pkt;
    foreach (i; 0 .. 64)
        assert(scaleUdp.pop(srv, pkt) && pkt.length == 1);
    assert(!scaleUdp.pop(srv, pkt));
    assert(scaleUdp.close(srv));
    scaleUdp.releaseArena();
}

@("peek and peekLength inspect the head datagram without consuming it")
unittest
{
    UdpTestEnv env;
    assert(env.setup());
    int srv = env.udp.bind(7);
    assert(env.udp.peekLength(srv) == 0);
    UdpPacket pkt;
    assert(!env.udp.peek(srv, pkt));

    static immutable ubyte[3] p1 = ['a', 'b', 'c'];
    ubyte[1514] frame, txBuf;
    size_t n = makeUdpFrame(env.localMac, env.peerMac, env.peerIp, env.localIp,
            1234, 7, p1[], true, frame[]);
    auto dres = env.stack.receiveFrame(frame[0 .. n], 10, txBuf[]);
    assert(env.udp.receive(env.stack, frame[0 .. n], dres, 10, txBuf[]).action == UdpRxAction.delivered);

    assert(env.udp.peekLength(srv) == 3);
    assert(env.udp.peek(srv, pkt) && pkt.length == 3 && pkt.data[0 .. 3] == p1[]);
    assert(env.udp.queued(srv) == 1);
    assert(env.udp.pop(srv, pkt) && pkt.length == 3 && pkt.data[0 .. 3] == p1[]);
    assert(env.udp.peekLength(srv) == 0);
}

@("connected 4-tuple filtering and SO_REUSEPORT demultiplexing")
unittest
{
    UdpTestEnv env;
    assert(env.setup());
    int a = env.udp.bind(5353, true);
    int b = env.udp.bind(5353, true);
    assert(a >= 0 && b >= 0 && a != b);
    assert(env.udp.isPortInUse(5353, false));
    assert(!env.udp.isPortInUse(5353, true));
    assert(env.udp.bind(5353, false) == -1);

    // Connecting a third socket to one peer captures only that 4-tuple.
    static immutable ubyte[4] peerA = [10, 0, 2, 2];
    static immutable ubyte[4] peerB = [10, 0, 2, 99];
    int c = env.udp.bind(5353, true);
    assert(c >= 0);
    env.udp.setPeer(c, peerA, 40000);
    assert(env.udp.selectSocketForRx(5353, peerA, 40000, env.localIp) == c);
    immutable int w = env.udp.selectSocketForRx(5353, peerB, 40001, env.localIp);
    assert(w == a || w == b);
    assert(env.udp.findConnected(5353, peerA, 40000) == c);
    env.udp.clearPeer(c);
    assert(env.udp.findConnected(5353, peerA, 40000) == -1);
}

@("loopback round trip through Ipv4Stack with an ephemeral client port")
unittest
{
    UdpTestEnv env;
    assert(env.setup());
    // Let the host resolve its own address on-link.
    env.stack.arp.update(env.localIp, env.localMac, 1);

    int srv = env.udp.bind(7);
    assert(srv >= 0);

    static immutable ubyte[4] req = ['P', 'I', 'N', 'G'];
    ubyte[1514] txBuf;
    size_t txLen;
    bool arpPending;
    int client;
    assert(env.udp.sendWildcard(env.stack, env.localIp, 7, req[], 10, txBuf[],
            txLen, arpPending, client));
    assert(!arpPending);
    assert(client >= 0);
    ushort clientPort = env.udp.localPortAt(client);
    assert(clientPort >= UDP_EPHEMERAL_FIRST && clientPort <= UDP_EPHEMERAL_LAST);

    // Feed the sent frame back into the stack (loopback).
    auto dres = env.stack.receiveFrame(txBuf[0 .. txLen], 11, txBuf[]);
    assert(dres.event == Ipv4RxEvent.deliverUdp);
    auto res = env.udp.receive(env.stack, txBuf[0 .. txLen], dres, 11, txBuf[]);
    assert(res.action == UdpRxAction.delivered);
    assert(res.socketIndex == srv);

    UdpPacket pkt;
    assert(env.udp.pop(srv, pkt));
    assert(pkt.srcIp == env.localIp);
    assert(pkt.srcPort == clientPort);
    assert(pkt.length == 4 && pkt.data[0 .. 4] == req[]);

    // Server replies to the ephemeral port; it demuxes to the client.
    static immutable ubyte[4] rep = ['P', 'O', 'N', 'G'];
    assert(env.udp.send(env.stack, srv, env.localIp, clientPort, rep[], 12,
            txBuf[], txLen, arpPending));
    auto dres2 = env.stack.receiveFrame(txBuf[0 .. txLen], 13, txBuf[]);
    auto res2 = env.udp.receive(env.stack, txBuf[0 .. txLen], dres2, 13, txBuf[]);
    assert(res2.action == UdpRxAction.delivered);
    assert(res2.socketIndex == client);

    UdpPacket pkt2;
    assert(env.udp.pop(client, pkt2));
    assert(pkt2.srcPort == 7);
    assert(pkt2.length == 4 && pkt2.data[0 .. 4] == rep[]);
}

@("a sent frame carries a wire-verifiable UDP checksum")
unittest
{
    UdpTestEnv env;
    assert(env.setup());
    int cli = env.udp.bind(1024);

    static immutable ubyte[3] payload = [0xAA, 0x00, 0xBB]; // odd length
    ubyte[1514] txBuf;
    size_t txLen;
    bool arpPending;
    assert(env.udp.send(env.stack, cli, env.peerIp, 53, payload[], 5, txBuf[], txLen, arpPending));
    assert(txLen == ETH_HLEN + 20 + 8 + 3);

    // Verify the emitted IPv4 and UDP checksums like a receiver would.
    import netkraft.net.wire.checksum : verifyChecksum;

    assert(verifyChecksum(txBuf[ETH_HLEN .. ETH_HLEN + 20]));
    const(ubyte)[] seg = txBuf[ETH_HLEN + 20 .. txLen];
    assert(transportChecksum(env.localIp, env.peerIp, 17, seg) == 0);
}

@("send refuses oversized payloads, bad slots, and honors MTU")
unittest
{
    UdpTestEnv env;
    assert(env.setup());
    int cli = env.udp.bind(1024);

    ubyte[1514] txBuf;
    size_t txLen;
    bool arpPending;

    ubyte[UDP_MAX_DATAGRAM + 1] big;
    assert(!env.udp.send(env.stack, cli, env.peerIp, 53, big[], 5, txBuf[], txLen, arpPending));
    assert(!env.udp.send(env.stack, -1, env.peerIp, 53, big[0 .. 4], 5,
            txBuf[], txLen, arpPending));
    assert(!env.udp.send(env.stack, UDP_MAX_SOCKETS, env.peerIp, 53,
            big[0 .. 4], 5, txBuf[], txLen, arpPending));

    // Exactly at the limit: 8 + 1472 = 1480 > MTU 1500 - 20: fits.
    assert(env.udp.send(env.stack, cli, env.peerIp, 53,
            big[0 .. UDP_MAX_DATAGRAM], 5, txBuf[], txLen, arpPending));
    assert(txLen == ETH_HLEN + 20 + 8 + UDP_MAX_DATAGRAM);
}

@("UdpEndpoint issues QUIC DCID tags, manages flow policy, and emits stateless Retry")
@trusted unittest
{
    import netkraft.net.classify : verifyQuicDcidTag;
    import netkraft.net.wire.endian : writeU32BE;

    UdpTestEnv env;
    assert(env.setup());

    PolicyState pol;
    static immutable ubyte[16] qKey = [
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c,
        0x2d, 0x2e, 0x2f, 0x30,
    ];
    pol.installKey(3, qKey, 0);
    pol.quicEnabled = true;
    pol.quicPort = 443;
    pol.setLoadLevel(2);

    env.udp.attachPolicy(&pol);
    assert(env.udp.activePolicy() == &pol);

    ubyte[QUIC_DCID_LEN] dcid;
    assert(env.udp.issueQuicDcid(ClassifyVerdict.high, 99, 10_000UL, dcid));
    ClassifyVerdict outTier;
    assert(verifyQuicDcidTag(pol, dcid[], 10_000UL, outTier));
    assert(outTier == ClassifyVerdict.high);

    int srv = env.udp.bind(443);
    assert(srv >= 0);
    assert(env.udp.promoteFlow(env.stack, srv, env.peerIp, 54000, ClassifyVerdict.high, 0));
    ClassifyVerdict fTier;
    auto tup = FlowTuple.fromBytes(env.localIp, 443, env.peerIp, 54000, IPPROTO_UDP);
    assert(pol.lookupFlow(tup, 10_000UL, fTier) && fTier == ClassifyVerdict.high);
    assert(env.udp.banFlow(env.stack, srv, env.peerIp, 54000, 0));
    assert(pol.lookupFlow(tup, 10_000UL, fTier) && fTier == ClassifyVerdict.drop);

    // QUIC Initial #1 triggers stateless Retry without queueing into srv rxQueue.
    static immutable ubyte[8] origDcid = [1, 2, 3, 4, 5, 6, 7, 8];
    static immutable ubyte[8] cliScid = [9, 10, 11, 12, 13, 14, 15, 16];
    ubyte[1200] init1;
    size_t p = 0;
    init1[p++] = 0xC3;
    writeU32BE(init1[p .. p + 4], 1);
    p += 4;
    init1[p++] = 8;
    init1[p .. p + 8] = origDcid[];
    p += 8;
    init1[p++] = 8;
    init1[p .. p + 8] = cliScid[];
    p += 8;
    init1[p++] = 0;

    ubyte[1514] rxBuf;
    ubyte[1514] txBuf;
    immutable size_t fLen = makeUdpFrame(env.localMac, env.peerMac, env.peerIp,
            env.localIp, 54001, 443, init1[], true, rxBuf[]);
    auto dres = env.stack.receiveFrame(rxBuf[0 .. fLen], 20_000UL, txBuf[]);
    auto res = env.udp.receive(env.stack, rxBuf[0 .. fLen], dres, 20_000UL, txBuf[]);
    assert(res.action == UdpRxAction.quicRetry);
    assert(res.quicRetryTx && res.txLen > 0 && res.txLen <= 96);
    assert(env.udp.queued(srv) == 0);

    // Client Initial #2 carrying server SCID and Retry Token is admitted and queued.
    immutable size_t qOff = ETH_HLEN + 20 + UDP_HLEN;
    immutable ubyte dOut = txBuf[qOff + 5];
    immutable size_t sOff = qOff + 6 + dOut;
    immutable ubyte sOut = txBuf[sOff];
    const(ubyte)[] srvScid = txBuf[sOff + 1 .. sOff + 1 + sOut];
    const(ubyte)[] rTok = txBuf[sOff + 1 + sOut .. sOff + 1 + sOut + QUIC_RETRY_TOKEN_LEN];

    ubyte[64] init2;
    size_t q = 0;
    init2[q++] = 0xC3;
    writeU32BE(init2[q .. q + 4], 1);
    q += 4;
    init2[q++] = sOut;
    init2[q .. q + sOut] = srvScid[];
    q += sOut;
    init2[q++] = 8;
    init2[q .. q + 8] = cliScid[];
    q += 8;
    init2[q++] = QUIC_RETRY_TOKEN_LEN;
    init2[q .. q + QUIC_RETRY_TOKEN_LEN] = rTok[];
    q += QUIC_RETRY_TOKEN_LEN;

    immutable size_t fLen2 = makeUdpFrame(env.localMac, env.peerMac,
            env.peerIp, env.localIp, 54001, 443, init2[0 .. q], true, rxBuf[]);
    auto dres2 = env.stack.receiveFrame(rxBuf[0 .. fLen2], 20_500UL, txBuf[]);
    auto res2 = env.udp.receive(env.stack, rxBuf[0 .. fLen2], dres2, 20_500UL, txBuf[]);
    assert(res2.action == UdpRxAction.delivered);
    assert(res2.socketIndex == srv);
    assert(env.udp.queued(srv) == 1);
}
