/// POSIX socket shims: a fixed-capacity descriptor table over the
/// runtime endpoints (ticket cf2dc557f0).
///
/// The table maps each descriptor to one UDP or TCP socket state. UDP
/// slots delegate to netkraft.net.udp.endpoint (bind table, RX ring,
/// checksums). TCP slots reuse the netkraft.net.tcp.endpoint
/// reassembly buffers and the netkraft.net.wire codecs, and drive the
/// socket-level BSD sequencing the RFC 793 rules encode. No call
/// allocates at runtime and no call blocks: each returns a result or a
/// SocketError, and the caller polls readiness.
///
/// Model-driven output bridge (ticket 531cc82d4b): established-state
/// output segments (data flush, keep-alive probes, and zero-window
/// persist probes) route through `modelOutputSegment` in
/// `netkraft.net.tcp.model_output`. Handshake, close, reset, and RTO
/// retransmit stay in the shim sequencer until model rules cover
/// them. This layer uses the same wire codec and sequence relations
/// that the model verifies and keeps transition conformance with the
/// pinned traces. Reliability timers (ticket 30c78c23e2): the
/// socket layer now runs its own retransmit, persist, and keep-alive
/// clock through tickTimers. It reuses the timer records, BSD backoff
/// lists, and pinned constants from netkraft.net.tcp.tcb, so the
/// model trace path and the interactive path share one timer
/// arithmetic. Host tests drive tickTimers from the virtual clock;
/// the Unikraft glue drives it from plat.unikraft.clock. Congestion
/// control keeps its window logic with the trace path; the transmit
/// path books every data segment in the bbr pacing schedule when
/// bbr is selected (ticket e8a828d3b3), so bursts spread at the
/// pacing rate while NewReno and CUBIC stay unpaced.
///
/// Descriptor layout: UDP descriptors use fd 0 to
/// POSIX_MAX_UDP_SOCKETS minus 1; TCP descriptors use the following
/// POSIX_MAX_TCP_SOCKETS numbers. accept hands out a preallocated TCP
/// descriptor, so one descriptor slot stays open per socket in every
/// state, as in BSD.
///
/// Frame flow: every call that can transmit takes a txFrameBuf and
/// reports the length of the last Ethernet frame it wrote (0 when it
/// wrote none). Each event produces at most one reply frame per slot,
/// so one buffer per call is enough. A unikernel glue layer pushes
/// each frame to its netdev; the host loopback tests feed it back to
/// ingest.
module netkraft.posix.socket;

import core.atomic : MemoryOrder, atomicFetchAdd, atomicLoad, atomicStore, cas;
import netkraft.meta.config : CongestionAlgo, DeterminizationPolicy, SocketLimits, TestLimits,
    RuntimeLimits, isValidPolicy, isValidSocketLimits, defaultPolicy, shouldAckImmediately;
import netkraft.net.classify : ClassifyVerdict, PolicyState, generateKeyedIsn,
    generateSynCookie, verifySynCookie, generateTfoCookie,
    generateTfoCookieDefault, verifyTfoCookie, verifyTfoCookieDefault,
    tfoCookieToBytes, tfoCookieFromBytes;
import netkraft.net.flow_steer : DEFAULT_FLOW_STEER_SEED, FlowSteerConfig, FlowSteerMode,
    MAX_FLOW_SHARDS, pickSteeredEphemeralPortWithConfig, shardForDirectionalFlow, shardForTuple;
import netkraft.net.flow_table : FlowHashMap, FlowTuple, SlotFreeList, nextPow2AtLeast;
import netkraft.net.ipv4.dispatch : Ipv4DispatchResult, Ipv4RxEvent, Ipv4Stack;
import netkraft.net.ipv6.dispatch : Ipv6DispatchResult, Ipv6RxEvent, Ipv6Stack;
import netkraft.net.ipv6.route : isZeroIp6;
import netkraft.net.wire.addr : IpAddr;
import netkraft.net.tcp.endpoint : TCPTV_PAWS_MS, TcpEndpoint, TcpEndpointT;
import netkraft.net.tcp.model_output : FlatRstAction, FlatSegmentIn, FlatSegmentOut,
    FlatSocketState, FlatTransitionResult, ModelSegment, ModelSockState,
    ModelTimerOutcome, flatAllowChallengeAck,
    flatInitSocketState, modelDeliverDrop, modelDeliverIn1, modelDeliverSegment, modelEvalRst,
    modelOutputSegmentForState, modelTick2Msl, modelTickKeep, modelTickPersist, modelTickRexmt;
import netkraft.net.tcp.options : RcvOptions, parseOptions, pawsAccept, scaleWindow;
import netkraft.net.tcp.reassembly : ReassemblyBuf;
import netkraft.net.tcp.congestion : BbrMode, CcAck, CcState, onAck, onDupAck, onTimeout;
import netkraft.net.tcp.seq : SeqForeign, SeqLocal, recvAcceptable;
import netkraft.net.tcp.tcb : RexmtTimer, RttInf, TCPTV_2MSL_TICKS, TCPTV_KEEP_INIT_TICKS,
    TCPTV_MIN_TICKS, TCPTV_RTOBASE_TICKS, TCP_MAXRXTSHIFT, TcpCb, UnitTimer, startRexmtTimer;
import netkraft.net.udp.endpoint : UDP_EPHEMERAL_FIRST, UDP_EPHEMERAL_LAST,
    UDP_MAX_DATAGRAM, UdpEndpoint, UdpEndpointT, UdpPacket;
import netkraft.net.wire.checksum : ipv6TransportChecksum, partialChecksumSeed,
    tcpChecksum, tcpv6Checksum, transportChecksum;
import netkraft.net.wire.endian : readU32BE, writeU16BE;
import netkraft.net.wire.headers : ETH_HLEN, IPV4_HLEN_MIN, IPPROTO_TCP, IPPROTO_UDP, Ipv4Header,
    TCP_ACK, TCP_FIN, TCP_HLEN_MIN, TCP_PSH, TCP_RST, TCP_SYN, TcpHeader,
    parseTcpHeader, writeTcpHeader;
import netkraft.net.wire.slice : MutPacketSlice, PacketSlice;
import netkraft.proto.types : RexmtMode;
import netkraft.util.checked : addExact, subExact, toExact;
public import netkraft.proto.types : TcpState;
import netkraft.meta.config : TargetArch;

@safe @nogc nothrow:

/// Concurrent UDP descriptors for the default TestLimits profile.
enum int POSIX_MAX_UDP_SOCKETS = cast(int) TestLimits.maxUdp;

/// Concurrent TCP descriptors for the default TestLimits profile,
/// listeners and accepted children together.
enum int POSIX_MAX_TCP_SOCKETS = cast(int) TestLimits.maxTcp;

/// Placeholder for the unacknowledged SYN octet at sendq index zero.
/// The model bridge prepends it when a Fast Open child queues send
/// bytes before its SYN,ACK is acknowledged. [Ticket 2fea09befc]
private immutable ubyte[1] MODEL_SYN_OCTET = [0];

/// First descriptor of each family for TestLimits.
enum int POSIX_FD_UDP_BASE = 0;
enum int POSIX_FD_TCP_BASE = POSIX_MAX_UDP_SOCKETS;

/// Largest accepted-connection backlog one listener holds in TestLimits.
enum uint POSIX_LISTEN_BACKLOG_MAX = TestLimits.listenBacklog;

/// Offload marks of the last frame one SocketTable emitted. seed is
/// the ticket f68a61f8b4 checksum mark. gsoTcp4 with gsoSize above
/// zero means the frame is one GSO frame the device must cut at
/// gsoSize boundaries. Staging code consumes both through
/// takeTxOffload. [Ticket f68a61f8b4, 81e97e63fb]
struct TxOffloadMark
{
    bool seed;
    bool gsoTcp4;
    ushort gsoSize;
}

/// Per-socket transmit and receive byte rings for TestLimits.
enum uint POSIX_TX_RING_BYTES = TestLimits.txRingBytes;
enum uint POSIX_RX_RING_BYTES = TestLimits.rxRingBytes;

/// Segment payload cap (Ethernet MTU minus IPv4 and TCP base headers).
enum uint POSIX_TCP_MSS = 1460;
enum uint POSIX_TCP6_MSS = 1440;

/// Segments carried in one GSO frame on a TSO4-negotiated device.
/// Two full segments plus header stay inside the 4096-byte pooled
/// netbuf object and the IPv4 staging buffers. [Ticket 81e97e63fb]
enum uint POSIX_TCP_GSO_MAX_SEGS = 2;

/// Ephemeral client ports, same private-use range as UDP (RFC 6335).
enum ushort POSIX_TCP_EPHEMERAL_FIRST = 49152;
enum ushort POSIX_TCP_EPHEMERAL_LAST = 65535;

/// Zero-window persist probe base interval. The probe interval
/// doubles per probe and caps at POSIX_PERSIST_MAX_MS, as BSD does
/// with the retransmit ceiling.
enum ulong POSIX_PERSIST_BASE_MS = 6_000;

/// Pump interval for a deferred close (ticket 2b0ac86a6b). While a
/// slot carries finPending, the persist timer re-arms at this fixed
/// interval, so queued ring bytes keep moving even when the peer
/// sends no further ACKs.
enum ulong POSIX_FIN_PUMP_MS = 100;

/// Zero-window probes for a deferred close before the connection
/// dies with a latched timeout. The cap bounds the pump at
/// POSIX_FIN_PUMP_PROBES_MAX * POSIX_FIN_PUMP_MS = 30 s of
/// unanswered probes. [Ticket cf59875abd]
enum uint POSIX_FIN_PUMP_PROBES_MAX = 300;

/// Retry limit for a pending RST when ARP or routing fails.
/// A busy sink does not count against this limit.
enum uint POSIX_RST_RETRY_MAX = 10;

/// Retry interval for a flush that deferred with no other clock:
/// unresolved ARP, a failed segment, or a pacing hold. The persist
/// timer carries it, so the retry re-enters the flush path.
/// [Ticket b2f72f1c7e]
enum ulong POSIX_TX_RETRY_MS = 1_000;

/// Retry interval for a flush the shard sink refused while busy
/// (ticket c2c1669fc1). A busy sink clears within milliseconds under
/// a delayed-completion datapath, and the pump drives the timer clock
/// every round, so one clock tick is enough to retry the same bytes
/// without waiting for any RTO. The persist timer carries it, like
/// the longer TX retry above.
enum ulong POSIX_TX_BUSY_RETRY_MS = 1;

/// Wall-clock cap for unbroken sinkBusy retries on a single slot.
/// After this duration without an accepted frame, the slot times out
/// so a wedged TX ring cannot pin descriptors and timers forever.
enum ulong POSIX_TX_BUSY_MAX_MS = 30_000;

/// Persist probe backoff cap: TCPTV_REXMTMAX = 64 s (TCP1_params.lem,
/// pinned in netkraft.net.tcp.tcb).
enum ulong POSIX_PERSIST_MAX_MS = 64_000;

/// Idle time before the first keep-alive probe. BSD uses
/// TCPTV_KEEPINIT (75 s) for the initial keep period; this layer
/// pins the same value.
enum ulong POSIX_KEEP_IDLE_MS = 75_000;

/// Keep-alive probe interval (BSD TCPTV_KEEPINTVL, 75 s; the same
/// pinned value as TCPTV_KEEP_INIT in netkraft.net.tcp.tcb).
enum ulong POSIX_KEEP_INTVL_MS = 75_000;

/// FIN_WAIT_2 max idle time: TCPTV_MAXIDLE = 8 * TCPTV_KEEPINTVL.
enum ulong POSIX_FIN_WAIT_2_MAXIDLE_MS = 8 * POSIX_KEEP_INTVL_MS;

/// Keep-alive probes without a peer answer before the connection
/// dies with a timeout (BSD TCP_KEEPCNT = 8).
enum ulong POSIX_KEEP_PROBES_MAX = 8;

/// Result or error code of one socket call. The shim never blocks: a
/// call that cannot complete now returns wouldBlock and the caller
/// polls readiness. closed names a reset or lost connection,
/// connRefused a RST answer to a connect, timeout an expired connect,
/// invalid a bad descriptor or wrong state, full a bound table,
/// backlog, or port range with no room, and messageTooBig an oversize
/// UDP datagram.
enum SocketError : ubyte
{
    ok,
    wouldBlock,
    closed,
    connRefused,
    timeout,
    invalid,
    full,
    messageTooBig, // datagram exceeds UDP_MAX_DATAGRAM
    addrInUse,
    connReset,
}

/// socket() type argument. stream maps to TCP, dgram to UDP.
enum SocketType : ubyte
{
    stream,
    dgram,
}

/// Readiness bits returned by SocketTable.ready. A poll or epoll shim
/// drives these without consuming data.
enum : ubyte
{
    READY_READABLE = 1,
    READY_WRITABLE = 2,
    READY_ERROR = 4,
}

/// One UDP descriptor: the UdpEndpoint slot (or -1 before bind) plus
/// the connected peer and an opaque OS socket handle.
/// Maximum held UDP datagrams per shard waiting on ARP/NDP resolution.
enum size_t UDP_PENDING_TX_CAP = 32;
/// Maximum age (ms) of a held UDP datagram before timer expiry drops it.
enum ulong UDP_PENDING_TX_TTL_MS = 2000;

/// One UDP datagram held while its next-hop neighbor resolves. [Ticket 8ed5a0d3cc]
private struct UdpPendingTx
{
@safe @nogc nothrow:
    bool active;
    bool isIpv6;
    bool bypassPmtu;
    ubyte tos;
    ubyte ttl;
    int endpointSlot;
    ushort dstPort;
    ubyte[4] dstIp;
    ubyte[16] dstIp6;
    ulong queuedMs;
    size_t length;
    ubyte[UDP_MAX_DATAGRAM] data;
}

private struct UdpSlot
{
@safe @nogc nothrow:
    bool used;
    bool boundOnce; // an explicit bind replaced the implicit one
    int endpointSlot; // UdpEndpoint slot index, or -1
    ubyte[4] localIp;
    ushort localPort;
    ubyte[4] peerIp;
    ushort peerPort;
    bool hasPeer;
    bool reusePort;
    SocketError softError; // latched ICMP error on connected UDP [Ticket 8ed5a0d3cc]
    bool wakeDipRx; // recv drained the queue since the last wake pass
    void* osSockHandle;
    bool isIpv6;
    bool v6Only;
    ubyte[16] localIp6;
    bool peerIsIpv6;
    ubyte[16] peerIp6;
}

/// Timer snapshot of one TCP descriptor, for tests and glue. A
/// deadline is absolute virtual time in milliseconds.
struct ShimTimers
{
@safe @nogc nothrow:
    bool rexmtArmed;
    RexmtMode rexmtMode;
    ubyte rexmtShift;
    ulong rexmtDeadline;
    bool persistArmed;
    ulong persistDeadline;
    bool keepArmed;
    ulong keepDeadline;
    ubyte keepProbes;
    bool delackArmed;
    ulong delackDeadline;
    bool finWait2Armed;
    ulong finWait2Deadline;
    bool connEstArmed;
    ulong connEstDeadline;
    bool pendingAck;
}

/// The pinned RTT estimator for the shim sequencer: no measured
/// samples exist at this layer, so computed_rto starts from
/// TCPTV_RTOBASE (3 s) and floors at TCPTV_MIN (1 s), exactly as
/// initial_cb programs the model cb (TCP1_auxFns.lem). The timer
/// path still applies the RFC 6298 2.3 clamp (ticket 8da92f8137):
/// while tf_srtt_valid is false the programmed base is the 1 s
/// initial RTO, not this seed.
private RttInf shimRttInf() pure @nogc nothrow
{
    RttInf ri;
    ri.t_srtt = TCPTV_RTOBASE_TICKS;
    ri.t_rttmin = TCPTV_MIN_TICKS;
    return ri;
}

/// Arm one shim retransmit timer through the pinned tcb arithmetic
/// (startRexmtTimer with the shim RttInf).
private void armShimRexmt(ref RexmtTimer tt, RexmtMode mode, uint shift, ulong nowMs)
{
    RttInf ri = shimRttInf();
    startRexmtTimer(tt, ri, mode, shift, nowMs);
}

/// One decoupled 2MSL TIME_WAIT record. Holding this state outside
/// TcpSlot lets close release the descriptor and its ring buffers
/// immediately upon entering TIME_WAIT.
private struct TimeWaitEntry
{
@safe @nogc nothrow:
    bool active;
    bool isIpv6;
    ubyte[4] localIp;
    ushort localPort;
    ubyte[4] peerIp;
    ushort peerPort;
    uint sndNxt;
    uint rcvNxt;
    uint tsRecent;
    bool tsRecentOpen;
    ulong tsRecentOpenedAt;
    ulong expireMs;
    ubyte[16] localIp6;
    ubyte[16] peerIp6;
}

static assert(TimeWaitEntry.sizeof == 80);

/// Append bytes to one ring slice, capped at the ring length.
private void ringPush(ubyte[] ring, ref size_t head, ref size_t count, const(ubyte)[] b) pure @nogc nothrow
{
    if (ring.length == 0)
        return;
    // Capacity is a power of two: config validation rejects other
    // profiles. Copy the two contiguous runs instead of looping per
    // byte with modulo. [Ticket 7aaa4d588c]
    immutable size_t mask = ring.length - 1;
    immutable size_t free = ring.length - count;
    immutable size_t n = b.length < free ? b.length : free;
    if (n == 0)
        return;
    immutable size_t tail = (head + count) & mask;
    immutable size_t first = n < ring.length - tail ? n : ring.length - tail;
    ring[tail .. tail + first] = b[0 .. first];
    ring[0 .. n - first] = b[first .. n];
    count += n;
}

/// Copy n bytes of a power-of-two ring starting at pos (pos must be
/// inside the ring). At most one wrap, so two slice copies replace
/// the per-byte modulo loop. [Ticket 7aaa4d588c]
private void ringPeek(const(ubyte)[] ring, size_t pos, size_t n, ubyte[] dst) pure @nogc nothrow
{
    immutable size_t first = n < ring.length - pos ? n : ring.length - pos;
    dst[0 .. first] = ring[pos .. pos + first];
    dst[first .. n] = ring[0 .. n - first];
}

/// Outcome of handing one segment to Ipv4Stack.sendPacket.
private enum SegSend : ubyte
{
    sent, // frame written to txFrameBuf
    arpPending, // ARP request frame written; retry after resolve
    failed, // no route or over MTU; no frame written
    sinkBusy, // the shard sink refused the built frame: nothing was
    // committed and nothing stays in txFrameBuf (ticket c2c1669fc1)
}

/// Shard frame sink the table calls for commit-after-accept (ticket
/// c2c1669fc1). ctx is the table. Return 1 when the sink took the
/// frame: it staged at the device or the sink holds it for retry.
/// Return 0 when the sink is busy: the frame did not leave, and the
/// table must keep its sequence space where it was. The sink runs on
/// the calling shard path under the same serialization as the bridge
/// entry that emitted the frame.
alias PosixEmitSink = int function(void* ctx, const(ubyte)* data, size_t len) @trusted @nogc nothrow;

/// Pointer bridge for the sink call inside @safe table code.
private int callEmitSink(PosixEmitSink sink, void* ctx, const(ubyte)[] frame) @trusted @nogc nothrow
{
    return sink(ctx, frame.ptr, frame.length);
}

/// Fixed-capacity descriptor table over one IPv4 stack, one UDP
/// endpoint, and one TCP endpoint, parameterized by SocketLimits.
/// All pointers outlive the table.
struct SocketTableT(SocketLimits L = TestLimits)
{
@safe @nogc nothrow:
    static assert(isValidSocketLimits(L));

    enum int MAX_UDP_SOCKETS = cast(int) L.maxUdp;
    enum int MAX_TCP_SOCKETS = cast(int) L.maxTcp;
    enum int FD_UDP_BASE = 0;
    enum int FD_TCP_BASE = MAX_UDP_SOCKETS;
    enum uint LISTEN_BACKLOG_MAX = L.listenBacklog;
    enum size_t LISTEN_BACKLOG_MASK = LISTEN_BACKLOG_MAX - 1; // power of two
    enum uint TX_RING_BYTES = L.txRingBytes;
    enum uint RX_RING_BYTES = L.rxRingBytes;
    enum uint MAX_TIME_WAIT = L.maxTimeWait;
    private enum size_t MAX_LISTENERS = MAX_TCP_SOCKETS < 16 ? MAX_TCP_SOCKETS : 16;

    /// Total descriptor capacity.
    enum int NDESCRIPTORS = MAX_UDP_SOCKETS + MAX_TCP_SOCKETS;

    /// One TCP descriptor. Sequence bookkeeping uses the pinned mod-2^32
    /// relations from netkraft.net.tcp.seq. RX/TX byte rings live in
    /// the table slab and attach only while a connection is active.
    private struct TcpSlot
    {
    @safe @nogc nothrow:
        bool used;
        bool appClosed; // close(2) ran; slot remains only to finish FIN exchange
        /// True between a close() that found unsent ring bytes and the
        /// flush that moves the last of them. The flush that drains the
        /// ring carries the FIN instead of a plain segment. [Ticket 2b0ac86a6b]
        bool finPending;
        bool closeWaitSend; // application send requested in CLOSE_WAIT
        bool rxShutdown; // SHUT_RD ran: discard later inbound payload
        // A data-after-close reset refused by the sink stays here until
        // commit-after-accept succeeds. The incoming segment owns these
        // fields so the retry has the same RST construction as the first try.
        bool rstPending;
        bool rstTimeoutClose; // an RTO close waits for RST acceptance
        bool listenerChildCloseRst; // listener close owns this pending RST
        uint rstRetries; // failed or ARP-pending RST retries
        ubyte rstFlags;
        uint rstSeq;
        uint rstAck;
        TcpState state;
        bool didBind; // an explicit bind already named the local quad
        bool reuseAddr; // SO_REUSEADDR: bind may pass a TIME_WAIT holder
        ubyte[4] localIp; // all-zero is the wildcard (ANY) address
        ushort localPort;
        ubyte[4] peerIp;
        ushort peerPort;
        bool hasPeer;
        // Cached next-hop MAC for TX segments: the resolved address
        // with the ARP epoch and entry expiry that proved it, and the
        // destination the proof belongs to. Cleared with the slot.
        // [Ticket 7aaa4d588c]
        ubyte[4] txMacIp;
        ubyte[6] txMac;
        uint txMacEpoch;
        ulong txMacUntilMs;
        bool txMacKnown;
        uint iss;
        SeqLocal sndUna;
        SeqLocal sndNxt;
        SeqForeign rcvNxt;
        uint sndWnd; // peer-advertised window
        // RFC 793 3.9 window tracking pair: the sequence and
        // acknowledgement numbers of the segment that last moved
        // sndWnd. A later segment may carry a window update only
        // when it passes this image. (Ticket deffa899f5)
        uint sndWl1; // raw seg seq of the last window image
        uint sndWl2; // raw seg ack of the last window image
        bool sndWlValid; // false until the first window image
        uint tsRecent; // RFC 7323 PAWS recent value (ticket f206c3baa3)
        bool tsRecentOpen; // the PAWS recent window is open
        ulong tsRecentOpenedAt; // virtual ms when the window opened
        bool synAcked; // our SYN is acknowledged
        bool synBusyRetry; // SYN or SYN,ACK hit sinkBusy. Retry via tt_persist.
        bool sinkBusyActive; // true while unbroken sinkBusy retries are pending
        ulong sinkBusySinceMs; // timestamp of the first refusal in this busy run
        bool finSent; // our FIN consumed one sequence number
        bool eofSeen; // peer FIN arrived and was acknowledged
        SocketError softError; // sticky SO_ERROR; ok means none
        int ringIdx = -1; // index into txSlab/rxSlab, or -1
        ubyte[] txRing;
        size_t txHead;
        size_t txCount; // bytes in the ring
        size_t txSent; // ring bytes already on the wire, unacked
        ubyte[] rxRing;
        size_t rxHead;
        size_t rxCount;
        uint lastRxWindow; // byte window carried by the last emitted TCP segment
        ubyte sndScale; // RFC 7323 peer shift (applied to inbound window)
        ubyte rcvScale; // RFC 7323 local shift (applied to outbound window)
        bool wscaleEnabled; // true when both SYN and SYN,ACK offered WSCALE
        bool rxWindowDirty; // recv freed space since the last pump check
        bool wakeDipTx; // send hit the TX ring bound since the last wake pass
        bool wakeDipRx; // recv drained the RX ring since the last wake pass
        int backlogIdx = -1; // index into listenBacklogSlab, or -1
        int[] backlog; // listener-only child slot slice
        size_t blHead;
        size_t blCount;
        size_t backlogLimit; // listen backlog capped at LISTEN_BACKLOG_MAX
        // TCP Fast Open server state (ticket 2fea09befc, RFC 7413). A
        // LISTEN slot records the setsockopt(TCP_FASTOPEN) backlog. A
        // child slot may carry a cookie grant for its SYN,ACK option.
        int tfoBacklog; // setsockopt backlog; 0 disables TFO on the slot
        bool tfoPendingSet; // listener: cookie queued for the next child
        ubyte[8] tfoPendingValue; // the queued grant cookie
        bool tfoGrantCookie; // child: answer the SYN,ACK with a cookie
        ubyte[8] tfoGrantValue; // cookie value the grant emits
        bool tfoEarly; // child born from a valid cookie: SYN,ACK unacked
        // TCP Fast Open client state (ticket b11a904f5e, RFC 7413).
        bool tfoConnectEnabled; // setsockopt(TCP_FASTOPEN_CONNECT)
        bool tfoClientActive; // active SYN carries kind-34 option
        bool tfoClientRequest; // active SYN asks for a cookie (empty kind-34)
        ubyte[16] tfoClientCookie; // cached cookie sent on active SYN
        ubyte tfoClientCookieLen; // valid octets in tfoClientCookie (0 or 4..16 even)
        size_t tfoSynDataLen; // early-data bytes carried by the active SYN
        bool tfoSynNeverSent; // SYN held by ARP/NDP or sinkBusy; retry TFO before fallback
        bool tfoFallbackDone; // one-shot plain SYN fallback already ran for this dial
        ulong sinceMs; // connect start, for connectTimeout
        RexmtTimer tt_rexmt; // RTO timer (tcpcb field 1, tcb.d)
        UnitTimer tt_persist; // zero-window persist timer (tcb.d record)
        UnitTimer tt_keep; // keep-alive timer (tcpcb field 2, tcb.d)
        UnitTimer tt_delack; // delayed-ACK deadline (ticket 85f7fd8cdb)
        UnitTimer tt_fin_wait_2; // FIN_WAIT_2 max-idle timer (TCPTV_MAXIDLE)
        UnitTimer tt_conn_est; // active-open deadline (TCPTV_KEEP_INIT)
        bool pendingAck; // an in-order data ACK is deferred onto a later frame
        ubyte delackSegs; // in-order segments waiting for their ACK
        ulong persistIntvlMs; // current persist probe interval
        ubyte keepProbes; // keep-alive probes sent since the last peer answer
        uint finPumpProbes; // zero-window pumps sent since a deferred close
        uint txRetryProbes; // failed non-finPending TX retries since last send
        ulong lastChallengeAckMs = ulong.max; // RFC 5961 4 budget stamp, ulong.max is never sent [Ticket b95ce8f8d8]
        CcState cc; // pacing schedule (ticket e8a828d3b3)
        uint sndCwnd = 10 * POSIX_TCP_MSS; // IW10 (ticket cc2574661e)
        uint sndSsthresh = 1_073_725_440;
        uint sndRecover;
        ubyte dupAcks;
        uint srttMs;
        ulong lastTxMs;
        bool rttSampleActive;
        uint rttSampleSeq;
        ulong rttSampleMs;
        uint bbrRoundDelivered;
        ulong bbrRoundStartMs;
        void* osSockHandle;
        bool isIpv6;
        bool v6Only;
        ubyte[16] localIp6;
        ubyte[16] peerIp6;
        bool peerIsIpv6;
        bool ndpAwaitResolve; // SYN held on NDP; pull the clock once when resolved
    }

    /// Sink adapter that drops delivered reassembly bytes after SHUT_RD.
    private struct DiscardSink
    {
    @safe @nogc nothrow:
        void put(const(ubyte)[] b) @safe @nogc nothrow
        {
        }
    }

    /// Sink adapter that appends delivered reassembly bytes to a slot RX
    /// ring (netkraft.net.tcp.reassembly insert callback).
    private struct RxRingSink
    {
    @safe @nogc nothrow:
        TcpSlot* slot;

        void put(const(ubyte)[] b) @safe @nogc nothrow
        {
            ringPush(slot.rxRing, slot.rxHead, slot.rxCount, b);
        }
    }

    private enum size_t TCP_HASH_CAP = nextPow2AtLeast(cast(size_t) MAX_TCP_SOCKETS * 2);
    private enum size_t TW_HASH_CAP = nextPow2AtLeast(cast(size_t) MAX_TIME_WAIT * 2);
    private enum size_t PORT_HASH_CAP = nextPow2AtLeast(
                (cast(size_t) MAX_TCP_SOCKETS + MAX_TIME_WAIT) * 2);
    private enum size_t TIMER_WORDS = (cast(size_t) MAX_TCP_SOCKETS + 63) / 64;

    private Ipv4Stack* stack_;
    private Ipv6Stack* stack6_;
    private UdpEndpointT!L* udp_;
    private TcpEndpointT!L* tcp_;
    private UdpSlot[MAX_UDP_SOCKETS] uslots;
    private UdpPendingTx[UDP_PENDING_TX_CAP] udpPendingTx;
    private size_t udpPendingCount;
    private bool udpPendingReady;
    private TcpSlot[MAX_TCP_SOCKETS] tslots;
    private TimeWaitEntry[MAX_TIME_WAIT] timeWaits;
    static if (!L.externalRings)
    {
        private ubyte[cast(size_t) MAX_TCP_SOCKETS * TX_RING_BYTES] txSlab;
        private ubyte[cast(size_t) MAX_TCP_SOCKETS * RX_RING_BYTES] rxSlab;
    }
    private ubyte[] extTxSlab;
    private ubyte[] extRxSlab;
    private size_t extRingBytes;
    private int[LISTEN_BACKLOG_MAX][MAX_LISTENERS] listenBacklogSlab;
    private SlotFreeList!MAX_LISTENERS backlogFree;
    private SlotFreeList!MAX_UDP_SOCKETS udpFree;
    private SlotFreeList!MAX_TCP_SOCKETS tcpFree;
    private SlotFreeList!MAX_TCP_SOCKETS ringFree;
    private size_t activeRings;
    private FlowHashMap!(int, TCP_HASH_CAP) tcpConnMap;
    private FlowHashMap!(int, TCP_HASH_CAP) tcpListenMap;
    private FlowHashMap!(int, TW_HASH_CAP) twMap;
    private FlowHashMap!(uint, PORT_HASH_CAP) portRefMap;
    private SlotFreeList!MAX_TIME_WAIT twFree;
    private int[MAX_TIME_WAIT] twPrev;
    private int[MAX_TIME_WAIT] twNext;
    private int twHead = -1;
    private int twTail = -1;
    private size_t twActiveCount;
    private ulong[TIMER_WORDS] activeTimerBits;
    private size_t activeTimerCount;
    /// Lower bound on the deadline of every armed socket timer
    /// (ticket 5b38339046). tickTimers returns 0 in O(1) while the
    /// clock stays below it. Arms lower it with one min(). Disarms
    /// and advances leave it alone: a bound below the truth only
    /// asks tickTimers for one conservative scan, never a wrong
    /// skip. A fire-free full scan rebuilds it to the true minimum.
    /// ulong.max means no timer is armed or no arm is noted.
    private ulong nextTimerDeadlineMs = ulong.max;

    /// Earliest armed TCP or 2MSL timer deadline in milliseconds, or ulong.max.
    ulong earliestTimerDeadlineMs() const pure
    {
        immutable ulong twExp = twHead < 0 ? ulong.max : timeWaits[twHead].expireMs;
        return nextTimerDeadlineMs < twExp ? nextTimerDeadlineMs : twExp;
    }

    /// Sticky per-descriptor event masks (ticket 583967efd0). A mark
    /// says the descriptor readiness may have changed since the last
    /// consumer pass. Two masks, one per consumer, because they run at
    /// different points: the wake mask feeds deliverReadiness, and the
    /// app mask feeds application event loops. The TX hold path wakes
    /// without servicing the app loop, so one shared mask would let the
    /// wake pass erase events the application has not seen. Marks land
    /// on every site that can move ready(): slot alloc and release,
    /// ingest, accept, recv, send, connect, close, and timer expiry.
    private ulong[(NDESCRIPTORS + 63) / 64] wakeBits;
    private ulong[(MAX_TCP_SOCKETS + 63) / 64] txPendingBits;
    private size_t txPendingCount;
    private size_t txDrainCursor;
    private ulong[(NDESCRIPTORS + 63) / 64] appBits;
    private size_t wakeCount;
    private size_t appCount;
    /// Bumped whenever a slot index is taken. The readiness delta
    /// tracks per-fd history, so a reused index must start from the
    /// closed state. Consumers compare this to their own snapshot.
    private uint[NDESCRIPTORS] fdGen;
    private ushort nextEphemeral = POSIX_TCP_EPHEMERAL_FIRST;
    private ushort nextUdpEphemeral = UDP_EPHEMERAL_FIRST;
    private uint issCounter = 1000;
    private CongestionAlgo ccAlgo = CongestionAlgo.newReno;
    /// Active-open establishment limit for tt_conn_est in milliseconds
    /// (ticket d54f7295cf). connect() arms the timer with this value.
    /// The default keeps the pinned TCPTV_KEEP_INIT of 75 s, so the
    /// model schedule stays intact unless a runtime lowers it. link()
    /// restores it for a zero-initialized table.
    private ulong connEstMs = TCPTV_KEEP_INIT_TICKS;
    private ulong clockUs;
    private ulong nextPacingDeadlineUs = ulong.max;
    /// True while the last emitted TCP or UDP frame carries a partial
    /// checksum seed that the submit path must claim. Staging code
    /// consumes it through takeTxChecksumSeed. [Ticket f68a61f8b4]
    private bool txSeedPending;
    /// GSO marks of the last emitted frame, claimed with the seed
    /// mark. [Ticket 81e97e63fb]
    private bool txGsoPending;
    private ushort txGsoSize;
    /// Commit-after-accept shard sink (ticket c2c1669fc1). When set,
    /// sendSlotSegment hands every built frame to this sink before it
    /// reports the frame sent, so a busy sink defers the commit
    /// instead of stranding bytes that already advanced snd_nxt. The
    /// registration phase sets it through setEmitSink; thread callers
    /// only read it. Without a sink (host tests, trace replay) the
    /// table keeps the buffer-return contract: the frame rides
    /// txFrameBuf and the caller stages it.
    private PosixEmitSink emitSink;
    /// True when the installed sink declared GSO acceptance at
    /// registration (ticket b6e694596f). GSO merging is allowed only
    /// for such a sink: the GlueFlush bridge contract smuggles the
    /// mark through the table, and a sink that does not claim it
    /// cannot deliver a marked frame. A merged frame such a sink
    /// refused used to sit in the bridge hold forever, silencing the
    /// connection. The registration phase sets it with the sink;
    /// thread callers only read it.
    private bool emitSinkGso;
    private PolicyState* policy_;
    private int fdBase_ = 0;
    private ushort shardId_ = 0;
    /// Observation counters for the ESTABLISHED in-order fast path
    /// (ticket 7aaa4d588c): inputs of the class, inputs the fast path
    /// took, and taken inputs that carried data. The sample PROF line
    /// reports them.
    ulong profFastTry;
    ulong profFastHit;
    ulong profFastDataHit;
    private ushort shardCount_ = 1;
    private ulong steerSeed_ = DEFAULT_FLOW_STEER_SEED;
    private FlowSteerConfig steerCfg_;

    /// Determinization policy for this table's delayed-ACK choices.
    /// Defaults to the shipped defaultPolicy. Samples behind the QEMU
    /// user-netting relay raise the every-N-segments rule to 1: that
    /// relay releases one segment per ACK, so the default rule can
    /// never fire and every multi-segment request waits out the full
    /// delayed-ACK timeout. [Ticket 09ca57b694]
    private DeterminizationPolicy ackPolicy_ = defaultPolicy;

    /// TCP Fast Open counters for diagnostics and the security pins
    /// (ticket 2fea09befc). The names mirror the PolicyStats cookie
    /// counters so the two stateless defenses read alike.
    struct TfoStats
    {
        ulong cookieIssued; // cookie grants emitted in SYN,ACK options
        ulong earlyAccepted; // SYNs whose cookie verified; children spawned
        ulong cookieRejected; // invalid or expired cookies; plain path taken
        ulong earlyDataBytes; // early-data octets copied into child rings
        ulong earlyDataDropped; // SYNs whose early data fell to budget
        // Client-side counters (ticket b11a904f5e).
        ulong clientRequestsSent; // empty kind-34 cookie requests emitted on SYN
        ulong clientCookiesStored; // cookies saved from SYN,ACK options
        ulong clientEarlySent; // active SYNs sent with cached cookie and early data
        ulong clientEarlyBytes; // early-data octets transmitted on active SYNs
        ulong clientFallbacks; // one-shot RTO fallbacks to a plain SYN
        ulong clientCookieForgotten; // cached cookies evicted on error or reject
    }

    TfoStats tfoStats;

    /// Client-side per-destination TFO cookie cache (ticket b11a904f5e).
    /// Fixed-capacity, zero-allocation, dual-stack, keyed by (isIpv6, peerIp)
    /// per RFC 7413 section 4.1.2.
    enum size_t TFO_CLIENT_CACHE_CAP = 64;
    enum ulong TFO_CLIENT_COOKIE_TTL_MS = 3_600_000UL;

    struct TfoCookieCacheEntry
    {
        bool used;
        bool isIpv6;
        ubyte[16] peerIp; // IPv4 sits in [0..3] with [4..15] zeroed
        ubyte cookieLen; // even length in 4..16
        ubyte[16] cookie;
        ulong storedAtMs;
        ulong lastUsedMs;
    }

    private TfoCookieCacheEntry[TFO_CLIENT_CACHE_CAP] tfoCache;
    private ulong tfoCookieTtlMs = TFO_CLIENT_COOKIE_TTL_MS;

    /// Overrides the client cookie cache TTL in milliseconds (0 uses default).
    void setTfoCookieTtlMs(ulong ttlMs) pure
    {
        tfoCookieTtlMs = ttlMs == 0 ? TFO_CLIENT_COOKIE_TTL_MS : ttlMs;
    }

    /// Seeds the initial ephemeral TCP port cursor inside
    /// [POSIX_TCP_EPHEMERAL_FIRST, POSIX_TCP_EPHEMERAL_LAST] so consecutive
    /// short-lived host processes do not collide on port 49152 against peer
    /// TIME_WAIT entries. [Ticket b11a904f5e]
    void setEphemeralSeed(uint seed) pure
    {
        enum uint RANGE = POSIX_TCP_EPHEMERAL_LAST - POSIX_TCP_EPHEMERAL_FIRST + 1;
        nextEphemeral = cast(ushort)(POSIX_TCP_EPHEMERAL_FIRST + (seed % RANGE));
    }

    /// Clears all cached client TFO cookies.
    void tfoCacheClear() pure
    {
        tfoCache = tfoCache.init;
    }

    private static ubyte[16] tfoKeyBytes(bool isIpv6, const ref ubyte[4] ip4,
            const ref ubyte[16] ip6) pure
    {
        ubyte[16] k;
        if (isIpv6)
            k = ip6;
        else
            k[0 .. 4] = ip4[];
        return k;
    }

    /// Looks up a fresh cached cookie for (isIpv6, ip4/ip6). Returns false
    /// when missing or expired (and evicts expired entries).
    bool tfoCacheLookup(bool isIpv6, const ref ubyte[4] ip4, const ref ubyte[16] ip6,
            ulong nowMs, out ubyte[16] cookieOut, out ubyte cookieLenOut) pure
    {
        cookieOut = cookieOut.init;
        cookieLenOut = 0;
        immutable ubyte[16] key = tfoKeyBytes(isIpv6, ip4, ip6);
        foreach (ref e; tfoCache)
        {
            if (!e.used || e.isIpv6 != isIpv6 || e.peerIp != key)
                continue;
            immutable ulong ttlMs = tfoCookieTtlMs == 0 ? TFO_CLIENT_COOKIE_TTL_MS : tfoCookieTtlMs;
            if (nowMs < e.storedAtMs || nowMs - e.storedAtMs >= ttlMs)
            {
                e = TfoCookieCacheEntry.init;
                return false;
            }
            e.lastUsedMs = nowMs;
            cookieOut = e.cookie;
            cookieLenOut = e.cookieLen;
            return true;
        }
        return false;
    }

    /// Stores a valid RFC 7413 cookie (even length 4..16) with LRU eviction.
    bool tfoCacheStore(bool isIpv6, const ref ubyte[4] ip4, const ref ubyte[16] ip6,
            const(ubyte)[] cookie, ulong nowMs) pure
    {
        if (cookie.length < 4 || cookie.length > 16 || (cookie.length & 1) != 0)
            return false;
        immutable ubyte[16] key = tfoKeyBytes(isIpv6, ip4, ip6);
        size_t victim = 0;
        ulong oldest = ulong.max;
        foreach (i, ref e; tfoCache)
        {
            if (e.used && e.isIpv6 == isIpv6 && e.peerIp == key)
            {
                e.cookie = e.cookie.init;
                e.cookie[0 .. cookie.length] = cookie[];
                e.cookieLen = cast(ubyte) cookie.length;
                e.storedAtMs = nowMs;
                e.lastUsedMs = nowMs;
                return true;
            }
            if (!e.used)
            {
                victim = i;
                oldest = 0;
            }
            else if (oldest > 0 && e.lastUsedMs < oldest)
            {
                oldest = e.lastUsedMs;
                victim = i;
            }
        }
        TfoCookieCacheEntry* dst = &tfoCache[victim];
        *dst = TfoCookieCacheEntry.init;
        dst.used = true;
        dst.isIpv6 = isIpv6;
        dst.peerIp = key;
        dst.cookie[0 .. cookie.length] = cookie[];
        dst.cookieLen = cast(ubyte) cookie.length;
        dst.storedAtMs = nowMs;
        dst.lastUsedMs = nowMs;
        return true;
    }

    /// Removes any cached cookie for (isIpv6, ip4/ip6). Returns true if removed.
    bool tfoCacheForget(bool isIpv6, const ref ubyte[4] ip4, const ref ubyte[16] ip6) pure
    {
        immutable ubyte[16] key = tfoKeyBytes(isIpv6, ip4, ip6);
        foreach (ref e; tfoCache)
        {
            if (e.used && e.isIpv6 == isIpv6 && e.peerIp == key)
            {
                e = TfoCookieCacheEntry.init;
                return true;
            }
        }
        return false;
    }

    /// Early-data budget: TFO_EARLY_BUDGET_BYTES total per
    /// TFO_EARLY_WINDOW_MS window in one table instance. A SYN whose
    /// payload does not fit the remaining budget completes the plain
    /// handshake and the data waits for the client retransmission. The
    /// budget bounds what a spoofed flood can push into sockets under
    /// RFC 7413 section 5, and it has the shape of the ICMP echo reply
    /// budget. [Ticket 2fea09befc, ticket 3294993c24]
    enum ulong TFO_EARLY_WINDOW_MS = 1_000UL;
    enum size_t TFO_EARLY_BUDGET_BYTES = 65_536;
    private ulong tfoEarlyWindowMs;
    private size_t tfoEarlyWindowBytes;

    private bool tfoBudgetTake(size_t bytes, ulong nowMs) pure
    {
        if (nowMs >= tfoEarlyWindowMs + TFO_EARLY_WINDOW_MS || nowMs < tfoEarlyWindowMs)
        {
            tfoEarlyWindowMs = nowMs;
            tfoEarlyWindowBytes = 0;
        }
        if (tfoEarlyWindowBytes + bytes > TFO_EARLY_BUDGET_BYTES)
            return false;
        tfoEarlyWindowBytes += bytes;
        return true;
    }

    /// Base descriptor number owned by this table.
    int descriptorBase() const pure
    {
        return fdBase_;
    }

    /// Exclusive upper descriptor bound owned by this table.
    int descriptorEnd() const pure
    {
        return fdBase_ + NDESCRIPTORS;
    }

    /// Shard index assigned to this table.
    ushort shardId() const pure
    {
        return shardId_;
    }

    /// Total active shard count configured for this table.
    ushort shardCount() const pure
    {
        return shardCount_;
    }

    /// Returns true when fd falls inside this table's descriptor range.
    bool ownsDescriptor(int fd) const pure
    {
        return fd >= fdBase_ && fd < fdBase_ + NDESCRIPTORS;
    }

    /// Returns true when any UDP or TCP slot is currently open.
    bool hasOpenDescriptors() const pure
    {
        foreach (ref u; uslots)
            if (u.used)
                return true;
        foreach (ref s; tslots)
            if (s.used)
                return true;
        return false;
    }

    /// Sets the descriptor base offset while no slots are open.
    bool setDescriptorBase(int base)
    {
        if (base < 0 || base > int.max - NDESCRIPTORS || hasOpenDescriptors())
            return false;
        fdBase_ = base;
        return true;
    }

    /// Assigns a shard id, shard count, and non-overlapping descriptor range.
    bool configureShard(ushort id, ushort totalShards, ulong seed = DEFAULT_FLOW_STEER_SEED)
    {
        FlowSteerConfig cfg = FlowSteerConfig.defaultSoftware(seed);
        return configureShardWithConfig(id, totalShards, cfg);
    }

    /// Assigns a shard id, shard count, descriptor range, and steering policy.
    bool configureShardWithConfig(ushort id, ushort totalShards, const ref FlowSteerConfig cfg)
    {
        if (totalShards == 0 || totalShards > MAX_FLOW_SHARDS || id >= totalShards
                || hasOpenDescriptors())
            return false;
        immutable long base64 = cast(long) id * cast(long) NDESCRIPTORS;
        if (base64 > int.max - NDESCRIPTORS)
            return false;
        fdBase_ = cast(int) base64;
        shardId_ = id;
        shardCount_ = totalShards;
        steerSeed_ = cfg.seed;
        steerCfg_ = cfg;
        return true;
    }

    /// Installs the commit-after-accept shard sink (ticket
    /// c2c1669fc1). When set, sendSlotSegment hands every built frame
    /// to this sink before it reports the frame sent, so a busy sink
    /// defers the commit instead of stranding bytes that already
    /// advanced snd_nxt. The registration phase sets it through
    /// setEmitSink; thread callers only read it. Without a sink (host
    /// tests, trace replay) the table keeps the buffer-return
    /// contract: the frame rides txFrameBuf and the caller stages it.
    /// sinkGso declares that this sink stages GSO-marked frames
    /// itself (it claims the full offload mark and its queue cuts
    /// them). Without the declaration the table emits plain segments
    /// only, whatever the device negotiated (ticket b6e694596f).
    /// Passing null restores the buffer-return contract. The sink
    /// contract lives on PosixEmitSink.
    void setEmitSink(PosixEmitSink sink, bool sinkGso = false) @trusted @nogc nothrow
    {
        emitSink = sink;
        emitSinkGso = sink !is null && sinkGso;
    }

    /// Sets the determinization policy that governs this table's
    /// delayed-ACK choices. Callers set it once, before the first
    /// traffic. An invalid policy is rejected and changes nothing.
    /// [Ticket 09ca57b694]
    bool setPolicy(const DeterminizationPolicy p)
    {
        if (!isValidPolicy(p))
            return false;
        ackPolicy_ = p;
        return true;
    }

    /// Updates the steering configuration used for outbound ephemeral port picks.
    void setSteerConfig(const ref FlowSteerConfig cfg)
    {
        steerCfg_ = cfg;
        steerSeed_ = cfg.seed;
    }

    /// Returns the active steering configuration of this table.
    ref const(FlowSteerConfig) steerConfig() const return
    {
        return steerCfg_;
    }

    /// Attach or detach the shared PolicyState for SYN cookies and flow control.
    void attachPolicy(PolicyState* policy) @trusted
    {
        policy_ = policy;
    }

    /// Returns the attached PolicyState pointer, or null when inactive.
    const(PolicyState)* activePolicy() const
    {
        return policy_;
    }

    /// Computes the canonical 4-tuple for an established/handshaking TCP descriptor.
    bool flowTupleOf(int fd, out FlowTuple tuple) const
    {
        int tidx;
        if (!resolveTcp(fd, tidx))
            return false;
        const TcpSlot* s = &tslots[tidx];
        if (!s.hasPeer)
            return false;
        ubyte[4] lip = s.localIp;
        if (isWildcardIp(lip))
        {
            if (stack_ is null)
                return false;
            lip = stack_.config.localIp;
        }
        tuple = connKey(lip, s.localPort, s.peerIp, s.peerPort);
        return true;
    }

    /// Promotes a connected TCP flow to tier in the attached PolicyState.
    bool promoteFlow(int fd, ClassifyVerdict tier = ClassifyVerdict.high, ulong expiresMs = 0)
    {
        FlowTuple tuple;
        if (policy_ is null || !flowTupleOf(fd, tuple))
            return false;
        return policy_.promoteFlow(tuple, tier, expiresMs);
    }

    /// Bans a connected TCP flow in the attached PolicyState so pollRx drops it immediately.
    bool banFlow(int fd, ulong expiresMs = 0)
    {
        FlowTuple tuple;
        if (policy_ is null || !flowTupleOf(fd, tuple))
            return false;
        return policy_.banFlow(tuple, expiresMs);
    }

    /// Clears any explicit PolicyState override for TCP flow fd.
    bool clearFlowPolicy(int fd)
    {
        FlowTuple tuple;
        if (policy_ is null || !flowTupleOf(fd, tuple))
            return false;
        return policy_.removeFlow(tuple);
    }

    /// Attaches the caller-owned IPv4 stack. Also installs the RFC 5927
    /// section 4.1 PMTU quote verifier into the stack, so a Frag Needed
    /// message must name a live connection before it lowers PMTU.
    /// [Ticket 3610db37d5] Returns false on a null pointer.
    bool link(Ipv4Stack* stack, UdpEndpointT!L* udp, TcpEndpointT!L* tcp)
    {
        if (stack is null || udp is null || tcp is null)
            return false;
        stack_ = stack;
        udp_ = udp;
        tcp_ = tcp;
        stack.pmtuQuoteValidator = &pmtuQuoteValid;
        // Support zero-initialized (.bss / = void) tables so large ServeLimits
        // instances avoid 100+ MB of .rodata __initZ / .data ELF bloat.
        if (nextTimerDeadlineMs == 0)
        {
            twHead = -1;
            twTail = -1;
            nextTimerDeadlineMs = ulong.max;
            nextPacingDeadlineUs = ulong.max;
            nextEphemeral = POSIX_TCP_EPHEMERAL_FIRST;
            nextUdpEphemeral = UDP_EPHEMERAL_FIRST;
            issCounter = 1000;
            ccAlgo = CongestionAlgo.newReno;
            connEstMs = TCPTV_KEEP_INIT_TICKS;
            if (shardCount_ == 0)
                shardCount_ = 1;
            if (steerSeed_ == 0)
                steerSeed_ = DEFAULT_FLOW_STEER_SEED;
            ackPolicy_ = defaultPolicy;
            tcpConnMap.setSeed(DEFAULT_FLOW_STEER_SEED);
            tcpListenMap.setSeed(DEFAULT_FLOW_STEER_SEED);
            twMap.setSeed(DEFAULT_FLOW_STEER_SEED);
            portRefMap.setSeed(DEFAULT_FLOW_STEER_SEED);
        }
        return true;
    }

    /// Attaches caller-owned mmap TX and RX ring arenas for all TCP slots.
    /// Must be called before any connection acquires rings.
    bool attachRingArenas(ubyte[] txArena, ubyte[] rxArena, size_t ringBytes) @trusted
    {
        if (activeRings != 0)
            return false;
        if (ringBytes < 2048 || ringBytes > 4 * 1024 * 1024)
            return false;
        if ((ringBytes & (ringBytes - 1)) != 0)
            return false;
        immutable size_t need = cast(size_t) MAX_TCP_SOCKETS * ringBytes;
        if (txArena.length < need || rxArena.length < need)
            return false;
        extTxSlab = txArena[0 .. need];
        extRxSlab = rxArena[0 .. need];
        extRingBytes = ringBytes;
        return true;
    }

    /// Returns the active per-socket TX/RX ring size in bytes.
    size_t effectiveRingBytes() const pure
    {
        return extRingBytes > 0 ? extRingBytes : RX_RING_BYTES;
    }

    /// Returns the RFC 7323 receive window scale shift for the active ring size.
    /// Returns 0 when ring size fits inside 16 bits so no WSCALE option is emitted.
    private ubyte desiredRcvScale() const pure
    {
        immutable size_t rb = effectiveRingBytes();
        if (rb <= 65_535)
            return 0;
        ubyte k = 1;
        while (k < 14 && (rb >> k) > 65_535)
            k += 1;
        return k;
    }

    /// Attaches an optional IPv6 stack for dual-stack operation
    /// (`Ticket 953a1254cf`). Also installs the RFC 5927 section 4.1 PMTU
    /// quote verifier, so a Packet Too Big message must name a live
    /// connection before it lowers PMTU. [Ticket 3610db37d5]
    bool linkV6(Ipv6Stack* stack6)
    {
        if (stack6 is null)
            return false;
        stack6_ = stack6;
        stack6.pmtuQuoteValidator = &pmtuQuoteValidV6;
        return true;
    }

    /// RFC 5927 section 4.1 verifier for a quoted ICMP error. True only
    /// when a live connection matches the quoted 4-tuple and the quoted
    /// TCP sequence number sits inside [SND.UNA, SND.NXT). The socket
    /// layer installs this on the IPv4 stack in link(). [Ticket 3610db37d5]
    bool pmtuQuoteValid(const ref ubyte[4] localIp, ushort localPort,
            const ref ubyte[4] peerIp, ushort peerPort, uint seq)
    {
        return quoteInSendWindow(tcpMatchSlot(peerIp, peerPort, localIp, localPort), seq);
    }

    /// IPv6 form of pmtuQuoteValid for a quoted ICMPv6 error. The socket
    /// layer installs this on the IPv6 stack in linkV6(). [Ticket 3610db37d5]
    bool pmtuQuoteValidV6(const ref ubyte[16] localIp6, ushort localPort,
            const ref ubyte[16] peerIp6, ushort peerPort, uint seq)
    {
        return quoteInSendWindow(tcpMatchSlotV6(peerIp6, peerPort, localIp6, localPort), seq);
    }

    /// True when idx names a live connection slot and seq sits in its
    /// send window [SND.UNA, SND.NXT). Mod-2^32 arithmetic keeps a
    /// wrapped window correct. An empty window proves nothing was in
    /// flight, so it never accepts a quote.
    private bool quoteInSendWindow(int idx, uint seq) const
    {
        if (idx < 0 || idx >= MAX_TCP_SOCKETS)
            return false;
        const TcpSlot* s = &tslots[idx];
        if (!s.used || s.state == TcpState.CLOSED || s.state == TcpState.LISTEN)
            return false;
        immutable uint una = s.sndUna.raw;
        immutable uint nxt = s.sndNxt.raw;
        if (nxt == una)
            return false;
        return cast(uint)(seq - una) < cast(uint)(nxt - una);
    }

    /// Returns true when an IPv6 stack is attached.
    bool hasIpv6() const pure
    {
        return stack6_ !is null;
    }

    /// Allocates an AF_INET6 dual-stack socket (RFC 3493 default: IPV6_V6ONLY = false).
    /// Returns the new descriptor, or -1 when the table is full.
    int socketV6(SocketType type)
    {
        int fd = socket(type);
        if (fd < 0)
            return -1;
        int idx;
        if (resolveUdp(fd, idx))
        {
            uslots[idx].isIpv6 = true;
            uslots[idx].v6Only = false;
            uslots[idx].localIp6 = (ubyte[16]).init;
        }
        else if (resolveTcp(fd, idx))
        {
            tslots[idx].isIpv6 = true;
            tslots[idx].v6Only = false;
            tslots[idx].localIp6 = (ubyte[16]).init;
            tslots[idx].peerIp6 = (ubyte[16]).init;
            tslots[idx].peerIsIpv6 = false;
        }
        return fd;
    }

    /// Sets RFC 3493 IPV6_V6ONLY on an AF_INET6 socket.
    SocketError setIpv6V6Only(int fd, bool v6Only)
    {
        int idx;
        if (resolveUdp(fd, idx))
        {
            if (!uslots[idx].isIpv6)
                return SocketError.invalid;
            uslots[idx].v6Only = v6Only;
            if (uslots[idx].endpointSlot >= 0)
                udp_.setBindFilter(uslots[idx].endpointSlot, true, v6Only,
                        uslots[idx].localIp, uslots[idx].localIp6);
            return SocketError.ok;
        }
        if (resolveTcp(fd, idx))
        {
            if (!tslots[idx].isIpv6)
                return SocketError.invalid;
            tslots[idx].v6Only = v6Only;
            return SocketError.ok;
        }
        return SocketError.invalid;
    }

    /// Reads RFC 3493 IPV6_V6ONLY on an AF_INET6 socket.
    SocketError getIpv6V6Only(int fd, out bool v6Only) const
    {
        v6Only = false;
        int idx;
        if (resolveUdp(fd, idx))
        {
            if (!uslots[idx].isIpv6)
                return SocketError.invalid;
            v6Only = uslots[idx].v6Only;
            return SocketError.ok;
        }
        if (resolveTcp(fd, idx))
        {
            if (!tslots[idx].isIpv6)
                return SocketError.invalid;
            v6Only = tslots[idx].v6Only;
            return SocketError.ok;
        }
        return SocketError.invalid;
    }

    /// Binds an AF_INET6 socket to a 16-byte IPv6 address (or :: / ::ffff:a.b.c.d) and port.
    SocketError bindV6(int fd, const ref ubyte[16] localIp6, ushort port)
    {
        immutable IpAddr addr = IpAddr.v6(localIp6);
        ubyte[4] v4Bind;
        if (addr.isIpv4Mapped())
        {
            bool v6Only;
            if (getIpv6V6Only(fd, v6Only) == SocketError.ok && v6Only)
                return SocketError.invalid;
            addr.extractIpv4Mapped(v4Bind);
        }
        auto err = bind(fd, v4Bind, port);
        if (err != SocketError.ok)
            return err;
        int idx;
        if (resolveUdp(fd, idx))
        {
            uslots[idx].isIpv6 = true;
            uslots[idx].localIp6 = localIp6;
            if (uslots[idx].endpointSlot >= 0)
                udp_.setBindFilter(uslots[idx].endpointSlot, true, uslots[idx].v6Only,
                        uslots[idx].localIp, localIp6);
        }
        else if (resolveTcp(fd, idx))
        {
            tslots[idx].isIpv6 = true;
            tslots[idx].localIp6 = localIp6;
        }
        return SocketError.ok;
    }

    /// Sends one UDP datagram from an AF_INET6 socket to a 16-byte IPv6 destination
    /// (or IPv4-mapped ::ffff:a.b.c.d when IPV6_V6ONLY is false).
    SocketError sendToV6(int fd, const ref ubyte[16] dstIp6, ushort dstPort,
            const(ubyte)[] data, ulong nowMs, ubyte[] txFrameBuf, out size_t txLen,
            const ubyte tos = 0, const ubyte ttl = 0, const bool bypassPmtu = false)
    {
        txLen = 0;
        int idx;
        if (!resolveUdp(fd, idx))
            return SocketError.invalid;

        immutable IpAddr dst = IpAddr.v6(dstIp6);
        if (dst.isIpv4Mapped())
        {
            if (uslots[idx].v6Only)
                return SocketError.invalid;
            ubyte[4] v4Dst;
            dst.extractIpv4Mapped(v4Dst);
            size_t written;
            return sendTo(fd, v4Dst, dstPort, data, nowMs, txFrameBuf, written, txLen,
                    tos, ttl, bypassPmtu);
        }

        if (stack6_ is null)
            return SocketError.invalid;
        if (uslots[idx].endpointSlot < 0)
        {
            int ep = udp_.bind(0);
            if (ep < 0)
                return SocketError.full;
            uslots[idx].endpointSlot = ep;
            uslots[idx].localPort = udp_.localPortAt(ep);
            udp_.setBindFilter(ep, true, uslots[idx].v6Only,
                    uslots[idx].localIp, uslots[idx].localIp6);
        }
        if (data.length > UDP_MAX_DATAGRAM - 20)
            return SocketError.messageTooBig;
        bool ndpPending;
        if (!udp_.sendV6(*stack6_, uslots[idx].endpointSlot, dstIp6, dstPort,
                data, nowMs, txFrameBuf, txLen, ndpPending, tos, ttl, bypassPmtu))
        {
            if (ndpPending)
            {
                ubyte[4] zero4;
                if (queueUdpPending(true, uslots[idx].endpointSlot, zero4, dstIp6,
                        dstPort, data, nowMs, tos, ttl, bypassPmtu))                    return SocketError.ok;
                return SocketError.wouldBlock;
            }
            return SocketError.messageTooBig;
        }
        if (stack6_.config.txChecksumOffload)
            txSeedPending = true;
        return SocketError.ok;
    }

    /// Receives one UDP datagram on an AF_INET6 socket, returning IPv6 or IPv4-mapped source.
    SocketError recvFromV6(int fd, ubyte[] buf, out size_t nread,
            out ubyte[16] srcIp6, out ushort srcPort)
    {
        nread = 0;
        srcPort = 0;
        int idx;
        if (!resolveUdp(fd, idx))
            return SocketError.invalid;
        markEvent(FD_UDP_BASE + idx);
        if (uslots[idx].endpointSlot < 0)
            return SocketError.wouldBlock;
        UdpPacket pkt;
        if (!udp_.pop(uslots[idx].endpointSlot, pkt))
            return SocketError.wouldBlock;
        if (!pkt.isIpv6 && uslots[idx].v6Only)
            return SocketError.wouldBlock;
        size_t copyLen = pkt.length < buf.length ? pkt.length : buf.length;
        buf[0 .. copyLen] = pkt.data[0 .. copyLen];
        nread = copyLen;
        srcPort = pkt.srcPort;
        srcIp6 = pkt.isIpv6 ? pkt.srcIp6 : IpAddr.v4(pkt.srcIp).toIpv4Mapped().asV6();
        if (uslots[idx].endpointSlot >= 0 && udp_.queued(uslots[idx].endpointSlot) == 0)
            uslots[idx].wakeDipRx = true;
        return SocketError.ok;
    }

    /// Accepts a pending connection on an AF_INET6 listener, returning native IPv6
    /// or IPv4-mapped `::ffff:a.b.c.d` peer address when dual-stack (`IPV6_V6ONLY == false`).
    SocketError acceptV6(int fd, out int childFd, out ubyte[16] peerIp6, out ushort peerPort)
    {
        ubyte[4] peer4;
        auto err = accept(fd, childFd, peer4, peerPort);
        if (err != SocketError.ok)
            return err;
        int cidx;
        if (resolveTcp(childFd, cidx) && tslots[cidx].peerIsIpv6)
            peerIp6 = tslots[cidx].peerIp6;
        else
            peerIp6 = IpAddr.v4(peer4).toIpv4Mapped().asV6();
        return SocketError.ok;
    }

    /// Reports and consumes the offload marks of the last frame this
    /// table emitted. seed true means the frame carries a checksum seed
    /// in its TCP or UDP checksum field, so the staging code must ask
    /// the submit path for device completion. gsoTcp4 true with
    /// gsoSize above zero means the frame is one GSO frame the device
    /// cuts into segments. Call once per emitted frame; ingest clears
    /// the marks at entry. [Ticket f68a61f8b4, 81e97e63fb]
    TxOffloadMark takeTxOffload()
    {
        TxOffloadMark mark;
        mark.seed = txSeedPending;
        mark.gsoTcp4 = txGsoPending;
        mark.gsoSize = txGsoSize;
        txSeedPending = false;
        txGsoPending = false;
        txGsoSize = 0;
        return mark;
    }

    /// Restores offload marks onto this table before retrying a held
    /// bridge frame. [Ticket 8d296d1753]
    void restoreTxOffload(TxOffloadMark mark)
    {
        txSeedPending = mark.seed;
        txGsoPending = mark.gsoTcp4;
        txGsoSize = mark.gsoSize;
    }

    /// Reports and consumes the partial-checksum mark of the last frame
    /// this table emitted. True means the frame carries a checksum seed
    /// in its TCP or UDP checksum field, so the staging code must ask
    /// the submit path for device completion. Call once per emitted
    /// frame; ingest clears the mark at entry. The call consumes any
    /// GSO mark of the same frame too; staging code that supports GSO
    /// uses takeTxOffload instead. [Ticket f68a61f8b4]
    bool takeTxChecksumSeed()
    {
        return takeTxOffload().seed;
    }

    /// Set the runtime congestion algorithm (ticket e8a828d3b3). With
    /// bbr the transmit path books each data segment in the pacing
    /// schedule and holds a flush until the virtual clock reaches the
    /// next release tick, so a burst spreads at the pacing rate. The
    /// window-based controllers (NewReno, CUBIC) run unpaced: their
    /// flushes carry whatever the peer window admits, exactly as
    /// before. Set this before any handshake whose trace must stay
    /// byte-exact; the shipped traces all default to NewReno.
    void congestion(CongestionAlgo algo)
    {
        ccAlgo = algo;
    }

    /// The active runtime congestion algorithm.
    CongestionAlgo congestionAlgo() const
    {
        return ccAlgo;
    }

    /// Sets the active-open establishment limit in milliseconds
    /// (ticket d54f7295cf). connect() arms tt_conn_est with this value,
    /// so a runtime can map a caller budget onto the model timer
    /// instead of waiting the pinned 75 s. A value of 0 changes
    /// nothing, so a caller with no budget leaves the default.
    /// Later connects use the new limit; an armed connect keeps its
    /// own deadline.
    void setConnectTimeoutMs(ulong ms) pure @nogc nothrow
    {
        if (ms != 0)
            connEstMs = ms;
    }

    /// The active-open establishment limit in milliseconds.
    ulong connectTimeoutMs() const pure @nogc nothrow
    {
        return connEstMs;
    }

    /// Sets the optional microsecond clock for sub-ms BBR pacing.
    /// Zero falls back to the 1 ms tick schedule.
    void setClockUs(ulong nowUs) pure @nogc nothrow
    {
        clockUs = nowUs;
        if (nextPacingDeadlineUs == 0)
            nextPacingDeadlineUs = ulong.max;
        if (nowUs > 0 && nextPacingDeadlineUs != ulong.max && nowUs >= nextPacingDeadlineUs)
            nextPacingDeadlineUs = ulong.max;
    }

    /// Earliest microsecond BBR pacing deadline pending, or ulong.max.
    ulong earliestPacingDeadlineUs() const pure @nogc nothrow
    {
        if (ccAlgo != CongestionAlgo.bbr || nextPacingDeadlineUs == 0)
            return ulong.max;
        return nextPacingDeadlineUs;
    }

    /// Clears any cached pacing deadline before a fresh TX drain pass.
    void resetPacingDeadline() pure @nogc nothrow
    {
        nextPacingDeadlineUs = ulong.max;
    }

    private bool ccEnabled() const pure @nogc nothrow
    {
        return ccAlgo != CongestionAlgo.newReno || clockUs > 0;
    }

    private void syncCcToSlot(ref TcpSlot s, const ref TcpCb cb) pure @nogc nothrow
    {
        s.sndCwnd = cb.snd_cwnd;
        s.sndSsthresh = cb.snd_ssthresh;
        s.sndRecover = cb.snd_recover.raw;
        s.dupAcks = cb.t_dupacks;
    }

    private TcpCb snapshotCcFromSlot(const ref TcpSlot s) pure @nogc nothrow
    {
        TcpCb cb;
        cb.snd_cwnd = s.sndCwnd > 0 ? s.sndCwnd : 10 * POSIX_TCP_MSS;
        cb.snd_ssthresh = s.sndSsthresh > 0 ? s.sndSsthresh : 1_073_725_440;
        cb.snd_una = s.sndUna;
        cb.snd_nxt = s.sndNxt;
        cb.snd_max = s.sndNxt;
        cb.snd_recover = SeqLocal(s.sndRecover);
        cb.t_dupacks = s.dupAcks;
        return cb;
    }

    private void applyCcAck(ref TcpSlot s, uint ackedBytes, uint priorFlight,
            uint ackRaw, ulong nowMs, size_t effMss) pure @nogc nothrow
    {
        if (!ccEnabled() || ackedBytes == 0)
            return;
        if (s.rttSampleActive && SeqLocal(ackRaw).gt(SeqLocal(s.rttSampleSeq)))
        {
            immutable ulong sample = nowMs > s.rttSampleMs ? (nowMs - s.rttSampleMs) : 1;
            immutable uint sampMs = sample > uint.max ? uint.max : cast(uint) sample;
            if (s.srttMs == 0)
                s.srttMs = sampMs;
            else
                s.srttMs = (s.srttMs * 7 + sampMs) / 8;
            if (s.srttMs == 0)
                s.srttMs = 1;
            s.rttSampleActive = false;
        }
        else if (s.srttMs == 0)
        {
            immutable ulong sample = nowMs > s.lastTxMs ? (nowMs - s.lastTxMs) : 1;
            s.srttMs = sample > 0 ? (sample > uint.max ? uint.max : cast(uint) sample) : 1;
        }
        TcpCb cb = snapshotCcFromSlot(s);
        immutable uint inFlight = s.sndNxt.raw >= s.sndUna.raw ? (s.sndNxt.raw - s.sndUna.raw) : 0;
        if (ccAlgo == CongestionAlgo.bbr)
        {
            immutable ulong sum = cast(ulong) s.bbrRoundDelivered + cast(ulong) ackedBytes;
            s.bbrRoundDelivered = sum > uint.max ? uint.max : cast(uint) sum;
            if (s.bbrRoundStartMs == 0)
                s.bbrRoundStartMs = nowMs;
            if (nowMs < s.bbrRoundStartMs + s.srttMs)
            {
                if (s.cc.bbr.btlBwBps == 0)
                {
                    immutable ulong grown = cast(ulong) cb.snd_cwnd + cast(ulong) ackedBytes;
                    s.sndCwnd = grown > uint.max ? uint.max : cast(uint) grown;
                }
                return;
            }
            immutable uint roundBytes = s.bbrRoundDelivered;
            s.bbrRoundDelivered = 0;
            s.bbrRoundStartMs = nowMs;
            onAck(cb, s.cc, CongestionAlgo.bbr, CcAck(roundBytes, priorFlight,
                    inFlight, cast(uint) effMss, s.srttMs, nowMs));
            immutable uint minCwnd = cast(uint)(effMss * (s.cc.bbr.mode == BbrMode.startup ? 10 : 4));
            if (cb.snd_cwnd < minCwnd)
                cb.snd_cwnd = minCwnd;
            syncCcToSlot(s, cb);
            return;
        }
        onAck(cb, s.cc, ccAlgo, CcAck(ackedBytes, priorFlight, inFlight,
                cast(uint) effMss, s.srttMs, nowMs));
        syncCcToSlot(s, cb);
    }

    private bool applyCcDupAck(ref TcpSlot s, uint inflight, ulong nowMs, size_t effMss) pure @nogc nothrow
    {
        if (!ccEnabled())
            return false;
        TcpCb cb = snapshotCcFromSlot(s);
        immutable bool retransmit = onDupAck(cb, s.cc, ccAlgo, cast(uint) effMss, inflight, nowMs);
        syncCcToSlot(s, cb);
        return retransmit;
    }

    private void applyCcTimeout(ref TcpSlot s, uint inflight, ulong nowMs, size_t effMss) pure @nogc nothrow
    {
        if (!ccEnabled())
            return;
        TcpCb cb = snapshotCcFromSlot(s);
        onTimeout(cb, s.cc, ccAlgo, cast(uint) effMss, inflight, nowMs);
        s.rttSampleActive = false;
        syncCcToSlot(s, cb);
    }

    private void markTxPending(int tidx) pure @nogc nothrow
    {
        if (tidx < 0 || tidx >= MAX_TCP_SOCKETS)
            return;
        immutable size_t w = cast(size_t) tidx >> 6;
        immutable ulong mask = 1UL << (cast(uint) tidx & 63u);
        if ((txPendingBits[w] & mask) == 0)
        {
            txPendingBits[w] |= mask;
            txPendingCount += 1;
        }
    }

    private void clearTxPending(int tidx) pure @nogc nothrow
    {
        if (tidx < 0 || tidx >= MAX_TCP_SOCKETS)
            return;
        immutable size_t w = cast(size_t) tidx >> 6;
        immutable ulong mask = 1UL << (cast(uint) tidx & 63u);
        if ((txPendingBits[w] & mask) != 0)
        {
            txPendingBits[w] &= ~mask;
            if (txPendingCount > 0)
                txPendingCount -= 1;
        }
    }

    /// Emits at most one queued data segment from a pending TCP slot using
    /// a round-robin cursor across txPendingBits.
    bool flushOnePendingTx(ulong nowMs, ubyte[] txFrameBuf, out size_t frameLen)
    {
        frameLen = 0;
        if (txPendingCount == 0)
            return false;
        immutable int start = txDrainCursor < MAX_TCP_SOCKETS ? cast(int) txDrainCursor : 0;
        foreach (pass; 0 .. 2)
        {
            int cur = pass == 0 ? start : 0;
            immutable int end = pass == 0 ? MAX_TCP_SOCKETS : start;
            while (cur < end)
            {
                immutable int tidx = nextBit(txPendingBits, cur, end);
                if (tidx < 0)
                    break;
                cur = tidx + 1;
                TcpSlot* s = &tslots[tidx];
                if (!s.used || s.txCount == s.txSent || (s.state != TcpState.ESTABLISHED
                        && s.state != TcpState.CLOSE_WAIT && !s.finPending))
                {
                    clearTxPending(tidx);
                    continue;
                }
                size_t flen;
                bool busy;
                immutable bool emitted = flushSegment(tidx, nowMs, txFrameBuf, flen, busy);
                if (s.txCount == s.txSent)
                    clearTxPending(tidx);
                if (flen > 0)
                {
                    txDrainCursor = (tidx + 1) < MAX_TCP_SOCKETS ? cast(size_t)(tidx + 1) : 0;
                    frameLen = flen;
                    return emitted || flen > 0;
                }
                if (busy)
                {
                    txDrainCursor = cast(size_t) tidx;
                    return false;
                }
            }
        }
        return false;
    }

    /// Seed the pacing bandwidth estimate (bytes/second) for the
    /// descriptor (ticket e8a828d3b3). A bbr sender with no bandwidth
    /// model releases immediately, so a paced test or the platform glue
    /// sets this estimate first; every data flush then spreads against
    /// it. Returns false for a UDP or unknown descriptor.
    bool pacingBtlBw(int fd, ulong bps)
    {
        int tidx;
        if (!resolveTcp(fd, tidx))
            return false;
        tslots[tidx].cc.bbr.btlBwBps = bps;
        return true;
    }

    /// The next release tick booked in the descriptor's pacing
    /// schedule (0 when the schedule is open). Model ticks are 1 ms,
    /// so callers compare against their virtual clock.
    ulong pacingNextTickOf(int fd) const
    {
        int tidx;
        if (!resolveTcp(fd, tidx))
            return 0;
        return tslots[tidx].cc.pacingNextSendTick(ccAlgo);
    }

    /// socket(2): allocate a descriptor. Returns the fd, or -1 when
    /// the family table is full. UDP binds on first use, as POSIX
    /// requires (socket creation alone assigns no address).
    int socket(SocketType kind)
    {
        if (kind == SocketType.dgram)
        {
            immutable int i = udpFree.alloc();
            if (i < 0)
                return -1;
            uslots[i] = UdpSlot.init;
            uslots[i].used = true;
            uslots[i].endpointSlot = -1;
            fdGen[FD_UDP_BASE + i] += 1;
            markEvent(FD_UDP_BASE + i); // the fd resolved before; writable now
            return fdBase_ + FD_UDP_BASE + i;
        }
        immutable int i = tcpFree.alloc();
        if (i < 0)
            return -1;
        tslots[i] = TcpSlot.init;
        tslots[i].used = true;
        fdGen[FD_TCP_BASE + i] += 1;
        markEvent(FD_TCP_BASE + i);
        return fdBase_ + FD_TCP_BASE + i;
    }

    /// Records the SO_REUSEPORT preference for a UDP descriptor.
    SocketError setReusePort(int fd, bool on)
    {
        int uidx;
        if (!resolveUdp(fd, uidx))
            return SocketError.invalid;
        uslots[uidx].reusePort = on;
        if (uslots[uidx].endpointSlot >= 0)
            udp_.setReusePort(uslots[uidx].endpointSlot, on);
        return SocketError.ok;
    }

    /// Records the SO_REUSEADDR preference for a descriptor (POSIX
    /// setsockopt(SOL_SOCKET, SO_REUSEADDR)). A later bind then passes
    /// a port whose only holders are TIME_WAIT records.
    SocketError setReuseAddr(int fd, bool on)
    {
        int tidx;
        if (!resolveTcp(fd, tidx))
        {
            int uidx;
            if (!resolveUdp(fd, uidx))
                return SocketError.invalid;
            return SocketError.ok; // UDP binds allow reuse in this release
        }
        tslots[tidx].reuseAddr = on;
        return SocketError.ok;
    }

    /// bind(2). UDP delegates to the endpoint bind table (a port in
    /// use or a full table reports full). TCP records the local quad
    /// on the descriptor; port 0 picks an ephemeral port. Rebinding a
    /// connected or listening socket reports invalid.
    SocketError bind(int fd, const ref ubyte[4] ip, ushort port)
    {
        int idx;
        if (!resolveUdp(fd, idx))
        {
            int tidx;
            if (!resolveTcp(fd, tidx))
                return SocketError.invalid;
            TcpSlot* s = &tslots[tidx];
            if (s.state != TcpState.CLOSED || s.hasPeer || s.didBind)
                return SocketError.invalid;
            ushort chosen = port;
            if (chosen == 0)
            {
                chosen = pickTcpPort();
                if (chosen == 0)
                    return SocketError.full;
            }
            else if (tcpPortTaken(chosen))
            {
                // SO_REUSEADDR: a TIME_WAIT holder alone does not block
                // the bind, matching bind(2) on Linux. A live listener
                // or connection reference still reports EADDRINUSE.
                bool twOnly = s.reuseAddr;
                if (twOnly)
                {
                    uint refs;
                    portRefMap.lookup(portKey(chosen), refs);
                    uint twRefs;
                    foreach (ref const tw; timeWaits)
                        if (tw.active && !tw.isIpv6 && tw.localPort == chosen)
                            twRefs += 1;
                    twOnly = refs == twRefs && twRefs > 0;
                }
                if (!twOnly)
                    return SocketError.addrInUse;
            }
            s.localIp = ip;
            s.localPort = chosen;
            s.didBind = true;
            addPortRef(chosen);
            return SocketError.ok;
        }
        UdpSlot* u = &uslots[idx];
        if (u.hasPeer)
            return SocketError.invalid;
        int fresh = udp_.bind(port, u.reusePort); // port 0 picks an ephemeral port
        if (fresh < 0)
            return udp_.isPortInUse(port, u.reusePort) ? SocketError.addrInUse : SocketError.full;
        if (u.endpointSlot >= 0)
            udp_.close(u.endpointSlot); // replace the implicit bind
        u.endpointSlot = fresh;
        u.boundOnce = true;
        u.localIp = ip;
        u.localPort = udp_.localPortAt(fresh);
        udp_.setBindFilter(fresh, u.isIpv6, u.v6Only, ip, u.localIp6);
        return SocketError.ok;
    }

    /// listen(2). TCP only. An unbound descriptor implicitly binds an
    /// ephemeral port first, as BSD does. backlog is capped at
    /// POSIX_LISTEN_BACKLOG_MAX.
    SocketError listen(int fd, int backlog)
    {
        int idx;
        if (!resolveTcp(fd, idx))
            return SocketError.invalid;
        TcpSlot* s = &tslots[idx];
        if (s.state == TcpState.LISTEN)
        {
            // Re-listen(2) on a listening socket is legal: Linux
            // updates the backlog and reports success. nginx does
            // exactly this, once when opening and once when
            // configuring its listening sockets.
            size_t repeat = backlog > 0 ? cast(size_t) backlog : LISTEN_BACKLOG_MAX;
            if (repeat > LISTEN_BACKLOG_MAX)
                repeat = LISTEN_BACKLOG_MAX;
            s.backlogLimit = repeat;
            return SocketError.ok;
        }
        if (s.state != TcpState.CLOSED)
            return SocketError.invalid;
        if (!acquireBacklog(*s))
            return SocketError.full;
        if (s.localPort == 0)
        {
            ushort p = pickTcpPort();
            if (p == 0)
            {
                releaseBacklog(*s);
                return SocketError.full;
            }
            s.localPort = p;
            addPortRef(p);
        }
        s.didBind = true;
        s.state = TcpState.LISTEN;
        if (s.isIpv6)
            tcpListenMap.insert(listenKey6(s.localIp6, s.localPort), idx);
        if (!s.isIpv6 || !s.v6Only)
            tcpListenMap.insert(listenKey(s.localIp, s.localPort), idx);
        size_t want = backlog > 0 ? cast(size_t) backlog : LISTEN_BACKLOG_MAX;
        if (want > LISTEN_BACKLOG_MAX)
            want = LISTEN_BACKLOG_MAX;
        s.backlogLimit = want;
        s.blHead = 0;
        s.blCount = 0;
        return SocketError.ok;
    }

    /// setsockopt(TCP_FASTOPEN). Linux semantics: the backlog argument
    /// arms the fast-open path on the slot, and 0 disables it. A
    /// backlog above the listen backlog still arms the path. The child
    /// queue itself stays capped by listen(2). The flag survives a
    /// re-listen, exactly as it survives one on Linux.
    /// [Ticket 2fea09befc]
    SocketError setFastOpen(int fd, int backlog)
    {
        int idx;
        if (!resolveTcp(fd, idx))
            return SocketError.invalid;
        if (backlog < 0)
            return SocketError.invalid;
        TcpSlot* s = &tslots[idx];
        s.tfoBacklog = backlog;
        return SocketError.ok;
    }

    /// getsockopt(TCP_FASTOPEN): the armed backlog, or 0 when the
    /// socket does not carry the option. -1 for a non-TCP descriptor.
    /// [Ticket 2fea09befc]
    int fastOpenBacklog(int fd)
    {
        int idx;
        if (!resolveTcp(fd, idx))
            return -1;
        return tslots[idx].tfoBacklog;
    }

    /// setsockopt(TCP_FASTOPEN_CONNECT=30). Arms client-side Fast Open on
    /// an unconnected TCP descriptor. [Ticket b11a904f5e]
    SocketError setFastOpenConnect(int fd, bool on)
    {
        int idx;
        if (!resolveTcp(fd, idx))
            return SocketError.invalid;
        TcpSlot* s = &tslots[idx];
        if (s.state != TcpState.CLOSED || s.hasPeer)
            return SocketError.invalid;
        s.tfoConnectEnabled = on;
        return SocketError.ok;
    }

    /// getsockopt(TCP_FASTOPEN_CONNECT): 1 when armed, 0 when off, -1 if invalid.
    int fastOpenConnect(int fd)
    {
        int idx;
        if (!resolveTcp(fd, idx))
            return -1;
        return tslots[idx].tfoConnectEnabled ? 1 : 0;
    }

    /// Starts an active TCP Fast Open connection (IPv4). On cache hit with
    /// payload bytes, emits SYN with kind-34 cookie plus early data (capped
    /// at MSS minus option bytes), sets sndNxt past the early data, and
    /// returns SocketError.ok with written set to queued bytes. On cache miss
    /// or empty payload, emits SYN with an empty kind-34 cookie request and
    /// returns SocketError.wouldBlock (-EINPROGRESS). [Ticket b11a904f5e]
    SocketError connectFastOpen(int fd, const ref ubyte[4] ip, ushort port,
            const(ubyte)[] data, ulong nowMs, ubyte[] txFrameBuf,
            out size_t written, out size_t txLen)
    {
        written = 0;
        txLen = 0;
        int tidx;
        if (!resolveTcp(fd, tidx))
            return SocketError.invalid;
        markEvent(FD_TCP_BASE + tidx);
        TcpSlot* s = &tslots[tidx];
        if (s.state == TcpState.CLOSED && s.hasPeer && !s.finSent
                && !s.rstPending && !s.peerIsIpv6 && s.peerIp == ip && s.peerPort == port)
            resetSpentDial(tidx);
        else if (s.state != TcpState.CLOSED || s.hasPeer)
            return SocketError.invalid;
        if (s.localPort == 0)
        {
            ushort p = shardCount_ <= 1 ? pickTcpPort() : pickSteeredTcpPort(s.localIp, ip, port);
            if (p == 0)
                return SocketError.full;
            s.localPort = p;
            addPortRef(p);
        }
        if (!acquireRings(*s))
            return SocketError.full;

        ubyte[16] zero6;
        ubyte[16] cached;
        ubyte cachedLen = 0;
        immutable bool cacheHit = tfoCacheLookup(false, ip, zero6, nowMs, cached, cachedLen);

        s.peerIp = ip;
        s.peerIp6 = zero6;
        s.peerIsIpv6 = false;
        s.peerPort = port;
        s.hasPeer = true;
        ubyte[4] issSrcIp = s.localIp;
        if (isWildcardIp(issSrcIp) && stack_ !is null)
            issSrcIp = stack_.config.localIp;
        s.iss = keyedIss(connKey(issSrcIp, s.localPort, ip, port), nowMs);
        s.sndUna = SeqLocal(s.iss);
        s.rcvNxt = SeqForeign(0);
        s.sndWnd = 0;
        s.rcvScale = desiredRcvScale();
        s.sndScale = 0;
        s.wscaleEnabled = false;
        s.sinceMs = nowMs;
        s.state = TcpState.SYN_SENT;
        s.tfoClientActive = true;
        s.tfoFallbackDone = false;
        s.tfoSynNeverSent = false;

        size_t n;
        SegSend r;
        if (cacheHit && data.length > 0)
        {
            immutable size_t tfoOptBytes = (((2 + cachedLen) + 3) / 4) * 4;
            immutable size_t optBytes = (s.rcvScale > 0 ? 8 : 4) + tfoOptBytes;
            immutable size_t maxEarly = POSIX_TCP_MSS > optBytes ? POSIX_TCP_MSS - optBytes : 0;
            immutable size_t ringCap = s.txRing.length;
            size_t queueTake = data.length < ringCap ? data.length : ringCap;
            size_t synTake = queueTake < maxEarly ? queueTake : maxEarly;
            if (queueTake > 0)
                ringPush(s.txRing, s.txHead, s.txCount, data[0 .. queueTake]);
            s.txSent = synTake;
            s.sndNxt = SeqLocal(s.iss + 1 + cast(uint) synTake);
            s.tfoClientRequest = false;
            s.tfoClientCookie = cached;
            s.tfoClientCookieLen = cachedLen;
            s.tfoSynDataLen = synTake;
            r = sendSlotSegment(*s, TCP_SYN, s.iss, 0, true, data[0 .. synTake],
                    nowMs, txFrameBuf, n);
            txLen = n;
            if (r == SegSend.failed)
            {
                s.state = TcpState.CLOSED;
                s.hasPeer = false;
                s.tfoClientActive = false;
                s.tfoClientCookieLen = 0;
                s.tfoSynDataLen = 0;
                s.txHead = 0;
                s.txCount = 0;
                s.txSent = 0;
                releaseRings(*s);
                return SocketError.invalid;
            }
            s.tfoSynNeverSent = (r == SegSend.arpPending || r == SegSend.sinkBusy);
            tfoStats.clientEarlySent += 1;
            tfoStats.clientEarlyBytes += synTake;
            written = queueTake;
        }
        else
        {
            s.sndNxt = SeqLocal(s.iss + 1);
            s.tfoClientRequest = true;
            s.tfoClientCookie = s.tfoClientCookie.init;
            s.tfoClientCookieLen = 0;
            s.tfoSynDataLen = 0;
            r = sendSlotSegment(*s, TCP_SYN, s.iss, 0, true, null, nowMs, txFrameBuf, n);
            txLen = n;
            if (r == SegSend.failed)
            {
                s.state = TcpState.CLOSED;
                s.hasPeer = false;
                s.tfoClientActive = false;
                s.tfoClientRequest = false;
                releaseRings(*s);
                return SocketError.invalid;
            }
            s.tfoSynNeverSent = (r == SegSend.arpPending || r == SegSend.sinkBusy);
            tfoStats.clientRequestsSent += 1;
            written = 0;
        }

        tcpConnMap.insert(connKey(s.localIp, s.localPort, s.peerIp, s.peerPort), tidx);
        armShimRexmt(s.tt_rexmt, RexmtMode.RexmtSyn, 0, nowMs);
        noteDeadline(s.tt_rexmt.deadline);
        if (r == SegSend.sinkBusy)
        {
            s.synBusyRetry = true;
            armTxBusyRetry(*s, nowMs);
        }
        s.tt_conn_est.arm(nowMs + connEstMs);
        noteDeadline(s.tt_conn_est.deadline);
        syncTimerBit(tidx);
        return (cacheHit && data.length > 0) ? SocketError.ok : SocketError.wouldBlock;
    }

    /// Starts an active IPv6 TCP Fast Open connection. [Ticket b11a904f5e]
    SocketError connectFastOpen6(int fd, const ref ubyte[16] peerIp6, ushort port,
            const(ubyte)[] data, ulong nowMs, ubyte[] txFrameBuf,
            out size_t written, out size_t txLen)
    {
        written = 0;
        txLen = 0;
        if (isZeroIp6(peerIp6))
            return SocketError.invalid;
        int tidx;
        if (!resolveTcp(fd, tidx))
            return SocketError.invalid;
        markEvent(FD_TCP_BASE + tidx);
        TcpSlot* s = &tslots[tidx];
        if (!s.isIpv6 || stack6_ is null)
            return SocketError.invalid;
        if (s.state == TcpState.CLOSED && s.hasPeer && !s.finSent
                && !s.rstPending && s.peerIsIpv6 && s.peerIp6 == peerIp6 && s.peerPort == port)
            resetSpentDial(tidx);
        else if (s.state != TcpState.CLOSED || s.hasPeer)
            return SocketError.invalid;
        if (s.localPort == 0)
        {
            ushort p = pickTcpPort();
            if (p == 0)
                return SocketError.full;
            s.localPort = p;
            addPortRef(p);
        }
        if (!acquireRings(*s))
            return SocketError.full;

        ubyte[4] zero4;
        ubyte[16] cached;
        ubyte cachedLen = 0;
        immutable bool cacheHit = tfoCacheLookup(true, zero4, peerIp6, nowMs, cached, cachedLen);

        s.peerIp6 = peerIp6;
        s.peerIsIpv6 = true;
        s.peerPort = port;
        s.hasPeer = true;
        ubyte[4] fakePeer;
        fakePeer[] = peerIp6[12 .. 16];
        if (stack_ !is null && (fakePeer == stack_.config.localIp || isWildcardIp(fakePeer)))
            fakePeer = [192, 0, 2, 1];
        s.peerIp = fakePeer;
        ubyte[16] issSrcIp6 = s.localIp6;
        if (isZeroIp6(issSrcIp6))
            issSrcIp6 = stack6_.config.localIp;
        s.iss = keyedIss(connKey6(issSrcIp6, s.localPort, peerIp6, port), nowMs);
        s.sndUna = SeqLocal(s.iss);
        s.rcvNxt = SeqForeign(0);
        s.sndWnd = 0;
        s.rcvScale = desiredRcvScale();
        s.sndScale = 0;
        s.wscaleEnabled = false;
        s.sinceMs = nowMs;
        s.state = TcpState.SYN_SENT;
        s.tfoClientActive = true;
        s.tfoFallbackDone = false;
        s.tfoSynNeverSent = false;

        size_t n;
        SegSend r;
        if (cacheHit && data.length > 0)
        {
            immutable size_t tfoOptBytes = (((2 + cachedLen) + 3) / 4) * 4;
            immutable size_t optBytes = (s.rcvScale > 0 ? 8 : 4) + tfoOptBytes;
            immutable size_t maxEarly = POSIX_TCP6_MSS > optBytes ? POSIX_TCP6_MSS - optBytes : 0;
            immutable size_t ringCap = s.txRing.length;
            size_t queueTake = data.length < ringCap ? data.length : ringCap;
            size_t synTake = queueTake < maxEarly ? queueTake : maxEarly;
            if (queueTake > 0)
                ringPush(s.txRing, s.txHead, s.txCount, data[0 .. queueTake]);
            s.txSent = synTake;
            s.sndNxt = SeqLocal(s.iss + 1 + cast(uint) synTake);
            s.tfoClientRequest = false;
            s.tfoClientCookie = cached;
            s.tfoClientCookieLen = cachedLen;
            s.tfoSynDataLen = synTake;
            r = sendSlotSegment(*s, TCP_SYN, s.iss, 0, true, data[0 .. synTake],
                    nowMs, txFrameBuf, n);
            txLen = n;
            if (r == SegSend.failed)
            {
                s.state = TcpState.CLOSED;
                s.hasPeer = false;
                s.peerIsIpv6 = false;
                s.tfoClientActive = false;
                s.tfoClientCookieLen = 0;
                s.tfoSynDataLen = 0;
                s.txHead = 0;
                s.txCount = 0;
                s.txSent = 0;
                releaseRings(*s);
                return SocketError.invalid;
            }
            s.tfoSynNeverSent = (r == SegSend.arpPending || r == SegSend.sinkBusy);
            tfoStats.clientEarlySent += 1;
            tfoStats.clientEarlyBytes += synTake;
            written = queueTake;
        }
        else
        {
            s.sndNxt = SeqLocal(s.iss + 1);
            s.tfoClientRequest = true;
            s.tfoClientCookie = s.tfoClientCookie.init;
            s.tfoClientCookieLen = 0;
            s.tfoSynDataLen = 0;
            r = sendSlotSegment(*s, TCP_SYN, s.iss, 0, true, null, nowMs, txFrameBuf, n);
            txLen = n;
            if (r == SegSend.failed)
            {
                s.state = TcpState.CLOSED;
                s.hasPeer = false;
                s.peerIsIpv6 = false;
                s.tfoClientActive = false;
                s.tfoClientRequest = false;
                releaseRings(*s);
                return SocketError.invalid;
            }
            s.tfoSynNeverSent = (r == SegSend.arpPending || r == SegSend.sinkBusy);
            tfoStats.clientRequestsSent += 1;
            written = 0;
        }

        s.ndpAwaitResolve = (r == SegSend.arpPending);
        tcpConnMap.insert(connKey6(s.localIp6, s.localPort, s.peerIp6, s.peerPort), tidx);
        armShimRexmt(s.tt_rexmt, RexmtMode.RexmtSyn, 0, nowMs);
        noteDeadline(s.tt_rexmt.deadline);
        if (r == SegSend.sinkBusy)
        {
            s.synBusyRetry = true;
            armTxBusyRetry(*s, nowMs);
        }
        s.tt_conn_est.arm(nowMs + connEstMs);
        noteDeadline(s.tt_conn_est.deadline);
        syncTimerBit(tidx);
        return (cacheHit && data.length > 0) ? SocketError.ok : SocketError.wouldBlock;
    }

    /// connect(2). UDP records the default peer and binds a local
    /// port. TCP sends one SYN and stays non-blocking: wouldBlock
    /// means the handshake is in progress (EINPROGRESS), and writable
    /// readiness with no softError reports its completion. connRefused
    /// arrives from a RST answer.
    SocketError connect(int fd, const ref ubyte[4] ip, ushort port, ulong nowMs,
            ubyte[] txFrameBuf, out size_t txLen)
    {
        txLen = 0;
        int uidx;
        if (resolveUdp(fd, uidx))
        {
            UdpSlot* u = &uslots[uidx];
            // connect(AF_UNSPEC): clear remote peer association.
            if (ip == [0, 0, 0, 0] && port == 0)
                return disconnectUdp(fd);
            if (u.endpointSlot < 0 && bindUdpImplicit(*u, ip, port) < 0)
                return SocketError.full;
            u.peerIp = ip;
            u.peerIp6 = (ubyte[16]).init;
            u.peerIsIpv6 = false;
            u.peerPort = port;
            u.hasPeer = true;
            udp_.setPeer(u.endpointSlot, ip, port);
            return SocketError.ok;
        }
        int tidx;
        if (!resolveTcp(fd, tidx))
            return SocketError.invalid;
        markEvent(FD_TCP_BASE + tidx); // state and error move on connect
        TcpSlot* s = &tslots[tidx];
        if (s.state == TcpState.CLOSED && s.hasPeer && !s.finSent
                && !s.rstPending && !s.peerIsIpv6 && s.peerIp == ip && s.peerPort == port)
        {
            // Repeat connect() on the endpoint of a finished dial
            // restarts the handshake, like Linux (ticket a442a57094).
            // Clear the spent dial's bookkeeping so the init below
            // sends a fresh SYN under a fresh establishment budget.
            // A different endpoint stays invalid: the descriptor is
            // spent for a new dial.
            resetSpentDial(tidx);
        }
        else if (s.state != TcpState.CLOSED || s.hasPeer)
            return SocketError.invalid;
        if (s.localPort == 0)
        {
            ushort p = shardCount_ <= 1 ? pickTcpPort() : pickSteeredTcpPort(s.localIp, ip, port);
            if (p == 0)
                return SocketError.full;
            s.localPort = p;
            addPortRef(p);
        }
        if (!acquireRings(*s))
            return SocketError.full;
        s.peerIp = ip;
        s.peerPort = port;
        s.hasPeer = true;
        ubyte[4] issSrcIp = s.localIp;
        if (isWildcardIp(issSrcIp) && stack_ !is null)
            issSrcIp = stack_.config.localIp;
        s.iss = keyedIss(connKey(issSrcIp, s.localPort, ip, port), nowMs);
        s.sndUna = SeqLocal(s.iss);
        s.sndNxt = SeqLocal(s.iss + 1);
        s.rcvNxt = SeqForeign(0);
        s.sndWnd = 0;
        s.rcvScale = desiredRcvScale();
        s.sndScale = 0;
        s.wscaleEnabled = false;
        s.sinceMs = nowMs;
        s.state = TcpState.SYN_SENT;
        size_t n;
        immutable SegSend r = sendSlotSegment(*s, TCP_SYN, s.sndNxt.raw - 1, 0,
                true, null, nowMs, txFrameBuf, n);
        txLen = n;
        if (r == SegSend.failed)
        {
            // No route or over MTU: fail now. An ARP-pending route
            // left the ARP request in txFrameBuf; connectPoll retries
            // the SYN after the peer resolves.
            s.state = TcpState.CLOSED;
            s.hasPeer = false;
            releaseRings(*s);
            return SocketError.invalid;
        }
        tcpConnMap.insert(connKey(s.localIp, s.localPort, s.peerIp, s.peerPort), tidx);
        // The SYN is outstanding: connect_1 arms both the retransmit
        // timer and the connection-establishment timer. The limit is
        // the table's active-open budget (ticket d54f7295cf), which is
        // TCPTV_KEEP_INIT unless a runtime shortened it.
        armShimRexmt(s.tt_rexmt, RexmtMode.RexmtSyn, 0, nowMs);
        noteDeadline(s.tt_rexmt.deadline);
        if (r == SegSend.sinkBusy)
        {
            s.synBusyRetry = true;
            armTxBusyRetry(*s, nowMs);
        }
        s.tt_conn_est.arm(nowMs + connEstMs);
        noteDeadline(s.tt_conn_est.deadline);
        syncTimerBit(tidx);
        return SocketError.wouldBlock; // EINPROGRESS: poll writable
    }

    /// Starts an active open to a true IPv6 peer (ticket ee381e295a).
    /// The slot must carry the IPv6 family: the v4 connect() above
    /// keeps its byte-exact contract for v1-v6 consumers. Same
    /// SYN_SENT machine as v4: same options, ISN keying, retransmit
    /// and establishment timers, and TX staging. A SYN held on
    /// neighbor resolution sets ndpAwaitResolve; the v6 ingest path
    /// pulls that clock when the neighbor resolves, like the ARP
    /// pull in armResolvedOpens.
    SocketError connect6(int fd, const ref ubyte[16] peerIp6, ushort port,
            ulong nowMs, ubyte[] txFrameBuf, out size_t txLen)
    {
        txLen = 0;
        if (isZeroIp6(peerIp6))
            return SocketError.invalid;
        int tidx;
        if (!resolveTcp(fd, tidx))
            return SocketError.invalid; // UDP slots have no v6 dial here
        markEvent(FD_TCP_BASE + tidx); // state and error move on connect
        TcpSlot* s = &tslots[tidx];
        if (!s.isIpv6)
            return SocketError.invalid; // v4 slots dial through connect()
        if (stack6_ is null)
            return SocketError.invalid; // no IPv6 stack: no v6 route
        if (s.state == TcpState.CLOSED && s.hasPeer && !s.finSent
                && !s.rstPending && s.peerIsIpv6 && s.peerIp6 == peerIp6 && s.peerPort == port)
        {
            // Repeat connect6() on the endpoint of a finished dial
            // restarts the handshake, like Linux (ticket a442a57094).
            resetSpentDial(tidx);
        }
        else if (s.state != TcpState.CLOSED || s.hasPeer)
            return SocketError.invalid;
        if (s.localPort == 0)
        {
            ushort p = pickTcpPort();
            if (p == 0)
                return SocketError.full;
            s.localPort = p;
            addPortRef(p);
        }
        if (!acquireRings(*s))
            return SocketError.full;
        s.peerIp6 = peerIp6;
        s.peerIsIpv6 = true;
        s.peerPort = port;
        s.hasPeer = true;
        // The flat model matches the wire 4-tuple. IPv6 frames carry
        // a deterministic fake IPv4 form (handleTcpV6): the peer's
        // low-order four bytes, replaced by a documentation prefix
        // when they collide with the local v4 address or are zero.
        // Seed the slot the same way so deliver_in_2 recognizes the
        // SYN,ACK. The v6 map keys stay authoritative for routing.
        ubyte[4] fakePeer;
        fakePeer[] = peerIp6[12 .. 16];
        if (stack_ !is null && (fakePeer == stack_.config.localIp || isWildcardIp(fakePeer)))
            fakePeer = [192, 0, 2, 1];
        s.peerIp = fakePeer;
        ubyte[16] issSrcIp6 = s.localIp6;
        if (isZeroIp6(issSrcIp6))
            issSrcIp6 = stack6_.config.localIp;
        s.iss = keyedIss(connKey6(issSrcIp6, s.localPort, peerIp6, port), nowMs);
        s.sndUna = SeqLocal(s.iss);
        s.sndNxt = SeqLocal(s.iss + 1);
        s.rcvNxt = SeqForeign(0);
        s.sndWnd = 0;
        s.rcvScale = desiredRcvScale();
        s.sndScale = 0;
        s.wscaleEnabled = false;
        s.sinceMs = nowMs;
        s.state = TcpState.SYN_SENT;
        size_t n;
        immutable SegSend r = sendSlotSegment(*s, TCP_SYN, s.sndNxt.raw - 1, 0,
                true, null, nowMs, txFrameBuf, n);
        txLen = n;
        if (r == SegSend.failed)
        {
            // No route or over MTU: fail now. An NDP-pending route
            // left the solicit request in txFrameBuf; the pull below
            // retries the SYN after the peer resolves.
            s.state = TcpState.CLOSED;
            s.hasPeer = false;
            s.peerIsIpv6 = false;
            releaseRings(*s);
            return SocketError.invalid;
        }
        s.ndpAwaitResolve = (r == SegSend.arpPending);
        tcpConnMap.insert(connKey6(s.localIp6, s.localPort, s.peerIp6, s.peerPort), tidx);
        // The SYN is outstanding: connect_1 arms both the retransmit
        // timer and the connection-establishment timer, under the
        // same active-open budget as the v4 path (d54f7295cf).
        armShimRexmt(s.tt_rexmt, RexmtMode.RexmtSyn, 0, nowMs);
        noteDeadline(s.tt_rexmt.deadline);
        if (r == SegSend.sinkBusy)
        {
            s.synBusyRetry = true;
            armTxBusyRetry(*s, nowMs);
        }
        s.tt_conn_est.arm(nowMs + connEstMs);
        noteDeadline(s.tt_conn_est.deadline);
        syncTimerBit(tidx);
        return SocketError.wouldBlock; // EINPROGRESS: poll writable
    }

    /// Drive a connect that is still in progress (for example after
    /// an ARP-pending first SYN). Reports the handshake result:
    /// wouldBlock while SYN_SENT, ok once established, or the sticky
    /// error. Resends the SYN when it is still outstanding.
    SocketError connectPoll(int fd, ulong nowMs, ubyte[] txFrameBuf, out size_t txLen)
    {
        txLen = 0;
        int idx;
        if (!resolveTcp(fd, idx))
            return SocketError.invalid;
        TcpSlot* s = &tslots[idx];
        if (s.softError != SocketError.ok && s.state == TcpState.CLOSED)
            return s.softError;
        if (s.state == TcpState.ESTABLISHED)
            return SocketError.ok;
        if (s.state != TcpState.SYN_SENT)
            return SocketError.invalid;
        size_t n;
        if (s.tfoClientActive && s.tfoSynNeverSent)
        {
            const(ubyte)[] early = null;
            ubyte[POSIX_TCP_MSS] earlyBuf;
            if (s.tfoSynDataLen > 0 && s.txRing.length > 0 && s.tfoSynDataLen <= earlyBuf.length)
            {
                ringPeek(s.txRing, s.txHead & (s.txRing.length - 1), s.tfoSynDataLen,
                        earlyBuf[0 .. s.tfoSynDataLen]);
                early = earlyBuf[0 .. s.tfoSynDataLen];
            }
            immutable SegSend sr = sendSlotSegment(*s, TCP_SYN, s.iss, 0, true, early,
                    nowMs, txFrameBuf, n);
            if (sr == SegSend.sent)
                s.tfoSynNeverSent = false;
            txLen = n;
            return SocketError.wouldBlock;
        }
        sendSlotSegment(*s, TCP_SYN, s.sndNxt.raw - 1, 0, true, null, nowMs, txFrameBuf, n);
        txLen = n;
        return SocketError.wouldBlock;
    }

    /// Remove dead unestablished children from a listener backlog while
    /// keeping live SYN_RECEIVED and established children in FIFO order.
    private void purgeDeadBacklog(TcpSlot* s)
    {
        if (s.blCount == 0)
            return;
        size_t kept = 0;
        foreach (k; 0 .. s.blCount)
        {
            immutable int child = s.backlog[(s.blHead + k) & LISTEN_BACKLOG_MASK];
            TcpSlot* c = &tslots[child];
            if (!c.used)
                continue;
            if (!c.synAcked && c.state == TcpState.CLOSED)
            {
                releaseSlot(child);
                continue;
            }
            s.backlog[kept] = child;
            kept += 1;
        }
        s.blHead = 0;
        s.blCount = kept;
    }

    /// accept(2): hand out the first completed connection. The child
    /// descriptor already exists (BSD allocates it when the SYN,ACK
    /// goes out). wouldBlock when the backlog is empty.
    SocketError accept(int fd, out int newFd, out ubyte[4] peerIp, out ushort peerPort)
    {
        newFd = -1;
        int idx;
        if (!resolveTcp(fd, idx))
            return SocketError.invalid;
        TcpSlot* s = &tslots[idx];
        if (s.state != TcpState.LISTEN)
            return SocketError.invalid;
        while (s.blCount > 0)
        {
            immutable int child = s.backlog[s.blHead];
            s.blHead = (s.blHead + 1) & LISTEN_BACKLOG_MASK;
            s.blCount -= 1;
            TcpSlot* c = &tslots[child];
            if (!c.used)
                continue;
            if (!c.synAcked && c.state == TcpState.CLOSED)
            {
                releaseSlot(child);
                continue;
            }
            if (s.blCount == 0)
                s.wakeDipRx = true; // drained: replay the next rise [Ticket 04c31c870b]
            markEvent(FD_TCP_BASE + idx); // backlog depth moved
            newFd = fdBase_ + FD_TCP_BASE + child;
            peerIp = c.peerIp;
            peerPort = c.peerPort;
            return SocketError.ok;
        }
        s.wakeDipRx = true; // drained: replay the next rise [Ticket 04c31c870b]
        markEvent(FD_TCP_BASE + idx);
        return SocketError.wouldBlock;
    }

    /// send(2) on a connected socket. UDP writes one datagram to the
    /// connected peer; a refusal (unresolved ARP, no route) reports
    /// wouldBlock and the datagram stays queued for retry. TCP copies
    /// bytes into the fixed transmit ring (a full ring reports
    /// wouldBlock and consumes nothing) and flushes one segment up to
    /// the peer window. written reports the accepted byte count.
    SocketError send(int fd, const(ubyte)[] data, ulong nowMs, ubyte[] txFrameBuf,
            out size_t written, out size_t txLen)
    {
        int uidx;
        if (resolveUdp(fd, uidx))
        {
            UdpSlot* u = &uslots[uidx];
            if (data.length > UDP_MAX_DATAGRAM)
            {
                // send_13 may autobind before reporting EMSGSIZE. Use
                // the wildcard peer when no connected peer exists.
                static immutable ubyte[4] anyIp = [0, 0, 0, 0];
                return sendTo(fd, anyIp, 0, data, nowMs, txFrameBuf, written, txLen);
            }
            if (!u.hasPeer)
            {
                written = 0;
                txLen = 0;
                return SocketError.invalid;
            }
            return sendTo(fd, u.peerIp, u.peerPort, data, nowMs, txFrameBuf, written, txLen);
        }
        static immutable ubyte[4] anyIp = [0, 0, 0, 0];
        return sendTo(fd, anyIp, 0, data, nowMs, txFrameBuf, written, txLen);
    }

    /// sendto(2). The address applies to UDP only; a UDP socket
    /// without an implicit or explicit bind gets an ephemeral bind.
    SocketError sendTo(int fd, const ref ubyte[4] ip, ushort port,
            const(ubyte)[] data, ulong nowMs, ubyte[] txFrameBuf, out size_t written,
            out size_t txLen, const ubyte tos = 0, const ubyte ttl = 0,
            const bool bypassPmtu = false)
    {
        written = 0;
        txLen = 0;
        int uidx;
        if (resolveUdp(fd, uidx))
        {
            UdpSlot* u = &uslots[uidx];
            if (u.endpointSlot < 0 && bindUdpImplicit(*u, ip, port) < 0)
                return SocketError.full;
            if (data.length > UDP_MAX_DATAGRAM)
                return SocketError.messageTooBig;
            bool arpPending;
            if (!udp_.send(*stack_, u.endpointSlot, ip, port, data, nowMs,
                    txFrameBuf, txLen, arpPending, tos, ttl, bypassPmtu))
            {
                if (arpPending)
                {
                    ubyte[16] zero16;
                    if (queueUdpPending(false, u.endpointSlot, ip, zero16,
                            port, data, nowMs, tos, ttl, bypassPmtu))                    {
                        written = data.length;
                        return SocketError.ok;
                    }
                    return SocketError.wouldBlock;
                }
                auto rt = stack_.routes.lookup(ip);
                if (rt.found)
                {
                    immutable ushort effMtu = stack_.pmtu.getMtu(ip, rt.mtu, nowMs);
                    if (20 + 8 + data.length > effMtu)
                        return SocketError.messageTooBig;
                }
                return SocketError.wouldBlock; // frame not consumed
            }
            written = data.length;
            if (stack_.config.txChecksumOffload)
                txSeedPending = true; // datagram carries a checksum seed
            return SocketError.ok;
        }
        int tidx;
        if (!resolveTcp(fd, tidx))
            return SocketError.invalid;
        markEvent(FD_TCP_BASE + tidx); // ring copy can flip writable
        TcpSlot* s = &tslots[tidx];
        if (s.softError != SocketError.ok)
            return s.softError;
        if (!s.hasPeer)
            return SocketError.invalid;
        if (s.state == TcpState.SYN_SENT || s.state == TcpState.SYN_RECEIVED)
            return SocketError.wouldBlock; // handshake still open
        if (s.state != TcpState.ESTABLISHED && s.state != TcpState.CLOSE_WAIT)
            return SocketError.closed;
        if (s.finPending || s.finSent)
            return SocketError.closed;
        if (s.state == TcpState.CLOSE_WAIT)
            s.closeWaitSend = true;
        immutable size_t space = s.txRing.length - s.txCount;
        if (space == 0)
        {
            // Ticket 1289ad1f34: the ring sits at its bound. A writer
            // parks on the writable edge now, so the pass that next
            // sees the edge must report it even if the snapshot never
            // saw the bound.
            s.wakeDipTx = true;
            return SocketError.wouldBlock; // ring full, nothing consumed
        }
        immutable size_t n = data.length < space ? data.length : space;
        ringPush(s.txRing, s.txHead, s.txCount, data[0 .. n]);
        written = n;
        if (s.txCount == s.txRing.length)
            s.wakeDipTx = true; // copy filled the ring to its bound
        s.txRetryProbes = 0;
        size_t flen;
        bool busy;
        flushSegment(tidx, nowMs, txFrameBuf, flen, busy);
        txLen = flen; // 0 when the flush emitted nothing [c2c1669fc1]
        if (s.txCount > s.txSent)
            markTxPending(tidx);
        else
            clearTxPending(tidx);
        if (s.sndWnd == 0 && s.txCount > s.txSent && !s.tt_persist.armed)
        {
            armPersist(*s, nowMs); // window closed: schedule a persist probe
            syncTimerBit(tidx);
        }
        return SocketError.ok;
    }

    /// recv(2) / read(2). Copies up to buf.length bytes. An empty but
    /// open socket reports wouldBlock. A peer FIN drained reports ok
    /// with n = 0 (EOF). A reset connection reports its soft error.
    SocketError recv(int fd, ubyte[] buf, out size_t n)
    {
        ubyte[4] ip;
        ushort port;
        return recvFrom(fd, buf, n, ip, port);
    }

    /// Receives one UDP datagram with its full queue entry (source,
    /// destination, TOS, TTL). Works for AF_INET and AF_INET6 slots.
    /// `truncated` reports that the datagram exceeded buf. [Ticket 8ed5a0d3cc]
    SocketError recvPacket(int fd, ubyte[] buf, out size_t n, out UdpPacket pkt,
            out ushort localPort, out bool truncated)
    {
        n = 0;
        localPort = 0;
        truncated = false;
        int uidx;
        if (!resolveUdp(fd, uidx))
            return SocketError.invalid;
        markEvent(FD_UDP_BASE + uidx);
        UdpSlot* u = &uslots[uidx];
        if (u.endpointSlot < 0 || !udp_.pop(u.endpointSlot, pkt))
            return SocketError.wouldBlock;
        if (!pkt.isIpv6 && u.isIpv6 && u.v6Only)
            return SocketError.wouldBlock;
        immutable size_t m = pkt.length < buf.length ? pkt.length : buf.length;
        buf[0 .. m] = pkt.data[0 .. m];
        n = m;
        truncated = pkt.length > buf.length;
        localPort = u.localPort;
        if (udp_.queued(u.endpointSlot) == 0)
            u.wakeDipRx = true;
        return SocketError.ok;
    }

    /// Peeks the oldest queued UDP datagram without removing it (MSG_PEEK).
    SocketError peekPacket(int fd, ubyte[] buf, out size_t n, out UdpPacket pkt,
            out ushort localPort, out bool truncated) const
    {
        n = 0;
        localPort = 0;
        truncated = false;
        int uidx;
        if (!resolveUdp(fd, uidx))
            return SocketError.invalid;
        const UdpSlot* u = &uslots[uidx];
        if (u.endpointSlot < 0 || !udp_.peek(u.endpointSlot, pkt))
            return SocketError.wouldBlock;
        if (!pkt.isIpv6 && u.isIpv6 && u.v6Only)
            return SocketError.wouldBlock;
        immutable size_t m = pkt.length < buf.length ? pkt.length : buf.length;
        buf[0 .. m] = pkt.data[0 .. m];
        n = m;
        truncated = pkt.length > buf.length;
        localPort = u.localPort;
        return SocketError.ok;
    }

    /// Connects a UDP descriptor to an IPv6 peer (4-tuple RX filter).
    SocketError connectV6(int fd, const ref ubyte[16] ip6, ushort port)
    {
        int uidx;
        if (!resolveUdp(fd, uidx))
            return SocketError.invalid;
        UdpSlot* u = &uslots[uidx];
        if (isZeroIp6(ip6) && port == 0)
            return disconnectUdp(fd);
        immutable IpAddr dst = IpAddr.v6(ip6);
        if (dst.isIpv4Mapped())
        {
            if (u.v6Only)
                return SocketError.invalid;
            ubyte[4] v4Dst;
            dst.extractIpv4Mapped(v4Dst);
            if (u.endpointSlot < 0 && bindUdpImplicit(*u, v4Dst, port) < 0)
                return SocketError.full;
            u.peerIp = v4Dst;
            u.peerIp6 = (ubyte[16]).init;
            u.peerIsIpv6 = false;
            u.peerPort = port;
            u.hasPeer = true;
            udp_.setPeer(u.endpointSlot, v4Dst, port);
            return SocketError.ok;
        }
        if (u.endpointSlot < 0)
        {
            int ep = udp_.bind(0, u.reusePort);
            if (ep < 0)
                return SocketError.full;
            u.endpointSlot = ep;
            u.localPort = udp_.localPortAt(ep);
            udp_.setBindFilter(ep, true, u.v6Only, u.localIp, u.localIp6);
        }
        u.peerIp = [0, 0, 0, 0];
        u.peerIp6 = ip6;
        u.peerIsIpv6 = true;
        u.peerPort = port;
        u.hasPeer = true;
        udp_.setPeerV6(u.endpointSlot, ip6, port);
        return SocketError.ok;
    }

    /// Clears the peer association on a UDP descriptor (connect AF_UNSPEC).
    SocketError disconnectUdp(int fd)
    {
        int uidx;
        if (!resolveUdp(fd, uidx))
            return SocketError.invalid;
        UdpSlot* u = &uslots[uidx];
        u.hasPeer = false;
        u.peerIsIpv6 = false;
        u.peerIp = [0, 0, 0, 0];
        u.peerIp6 = (ubyte[16]).init;
        u.peerPort = 0;
        if (u.endpointSlot >= 0)
            udp_.clearPeer(u.endpointSlot);
        return SocketError.ok;
    }

    /// True when fd names an open UDP descriptor.
    bool isUdpDescriptor(int fd) const
    {
        int uidx;
        return resolveUdp(fd, uidx);
    }

    /// Queries the stored SO_REUSEPORT flag on a UDP descriptor.
    bool udpReusePortOf(int fd) const
    {
        int uidx;
        if (!resolveUdp(fd, uidx))
            return false;
        return uslots[uidx].reusePort;
    }

    /// recvfrom(2). The source address applies to UDP (truncated to
    /// buf.length, like POSIX without MSG_TRUNC).
    SocketError recvFrom(int fd, ubyte[] buf, out size_t n, out ubyte[4] srcIp, out ushort srcPort)
    {
        n = 0;
        srcIp = [0, 0, 0, 0];
        srcPort = 0;
        int uidx;
        if (resolveUdp(fd, uidx))
        {
            markEvent(FD_UDP_BASE + uidx); // pop can drop the queue to empty
            UdpSlot* u = &uslots[uidx];
            UdpPacket pkt;
            if (u.endpointSlot < 0 || !udp_.pop(u.endpointSlot, pkt))
                return SocketError.wouldBlock;
            immutable size_t m = pkt.length < buf.length ? pkt.length : buf.length;
            buf[0 .. m] = pkt.data[0 .. m];
            srcIp = pkt.srcIp;
            srcPort = pkt.srcPort;
            n = m;
            if (u.endpointSlot >= 0 && udp_.queued(u.endpointSlot) == 0)
                u.wakeDipRx = true; // drained: replay the next rise [Ticket 1289ad1f34]
            return SocketError.ok;
        }
        int tidx;
        if (!resolveTcp(fd, tidx))
            return SocketError.invalid;
        markEvent(FD_TCP_BASE + tidx); // drain can clear readable
        TcpSlot* s = &tslots[tidx];
        if (s.rxCount > 0)
        {
            immutable size_t m = s.rxCount < buf.length ? s.rxCount : buf.length;
            // Two contiguous runs: the ring is a power of two.
            // [Ticket 7aaa4d588c]
            ringPeek(s.rxRing, s.rxHead, m, buf[0 .. m]);
            s.rxHead = (s.rxHead + m) & (s.rxRing.length - 1);
            s.rxCount = subExact(s.rxCount, m);
            if (m > 0 && !s.rxShutdown && (s.state == TcpState.ESTABLISHED
                    || s.state == TcpState.FIN_WAIT_1 || s.state == TcpState.FIN_WAIT_2))
            {
                s.rxWindowDirty = true;
                noteDeadline(0);
                syncTimerBit(tidx);
            }
            if (m > 0 && s.rxCount == 0)
                s.wakeDipRx = true; // drained: replay the next rise [Ticket 1289ad1f34]
            n = m;
            return SocketError.ok;
        }
        if (s.eofSeen)
            return SocketError.ok; // EOF: zero-length read
        if (s.softError != SocketError.ok)
            return s.softError;
        if (s.state == TcpState.ESTABLISHED || s.state == TcpState.SYN_RECEIVED
                || s.state == TcpState.SYN_SENT || s.state == TcpState.FIN_WAIT_1
                || s.state == TcpState.FIN_WAIT_2)
        {
            s.wakeDipRx = true; // empty at EAGAIN: replay the next rise [Ticket 04c31c870b]
            return SocketError.wouldBlock;
        }
        return SocketError.closed;
    }

    /// close(2). UDP frees the endpoint slot. A TCP listener frees
    /// queued children and their rings too. A connected TCP socket sends
    /// FIN and enters FIN_WAIT_1 or LAST_ACK (or sends RST during the
    /// handshake and frees the slot). A close that finds unsent ring
    /// bytes defers: the FIN rides the flush that drains the ring
    /// (ticket 2b0ac86a6b). The descriptor handle clears now,
    /// and the slot and its rings release when TIME_WAIT or LAST_ACK ends.
    SocketError close(int fd, ulong nowMs, ubyte[] txFrameBuf, out size_t txLen)
    {
        txLen = 0;
        int uidx;
        if (resolveUdp(fd, uidx))
        {
            UdpSlot* u = &uslots[uidx];
            if (u.endpointSlot >= 0)
            {
                cancelUdpPending(u.endpointSlot);
                udp_.close(u.endpointSlot);
            }
            *u = UdpSlot.init;
            udpFree.release(uidx);
            fdGen[FD_UDP_BASE + uidx] += 1;
            markEvent(FD_UDP_BASE + uidx); // the fd stops resolving
            return SocketError.ok;
        }
        int tidx;
        if (!resolveTcp(fd, tidx))
            return SocketError.invalid;
        markEvent(FD_TCP_BASE + tidx); // appClosed or release changes ready
        TcpSlot* s = &tslots[tidx];
        size_t flen;
        if (s.state == TcpState.LISTEN)
        {
            // close_8: initialize every eligible child before the first
            // send. Buffer-only callers drain later through timers.
            foreach (k; 0 .. s.blCount)
            {
                immutable int child = s.backlog[(s.blHead + k) & LISTEN_BACKLOG_MASK];
                TcpSlot* c = &tslots[child];
                if (!c.used)
                    continue;
                if (c.state == TcpState.CLOSED || c.state == TcpState.LISTEN
                        || c.state == TcpState.SYN_SENT)
                {
                    releaseSlot(child);
                    continue;
                }
                c.listenerChildCloseRst = true;
                c.appClosed = true;
                if (!c.rstPending)
                {
                    c.rstPending = true;
                    c.rstTimeoutClose = false;
                    c.rstRetries = 0;
                    c.rstFlags = cast(ubyte)(TCP_RST | TCP_ACK);
                    c.rstSeq = c.sndNxt.raw;
                    c.rstAck = c.rcvNxt.raw;
                    c.tt_rexmt.clear();
                    c.tt_persist.clear();
                    c.tt_keep.clear();
                    c.tt_delack.clear();
                    c.tt_fin_wait_2.clear();
                    c.tt_conn_est.clear();
                    c.pendingAck = false;
                    c.delackSegs = 0;
                    c.rxWindowDirty = false;
                    c.finPending = false;
                    c.finPumpProbes = 0;
                    armTxBusyRetry(*c, nowMs);
                    syncTimerBit(child);
                }
            }
            foreach (k; 0 .. s.blCount)
            {
                immutable int child = s.backlog[(s.blHead + k) & LISTEN_BACKLOG_MASK];
                TcpSlot* c = &tslots[child];
                if (!c.used || !c.listenerChildCloseRst)
                    continue;
                size_t childLen;
                immutable SegSend res = sendPendingRst(child, nowMs, txFrameBuf, childLen);
                if (res != SegSend.sent || emitSink is null)
                {
                    txLen = childLen;
                    break;
                }
            }
            releaseSlot(tidx);
            return SocketError.ok;
        }
        if (s.hasPeer)
        {
            if (s.state == TcpState.ESTABLISHED || s.state == TcpState.CLOSE_WAIT)
            {
                // RFC 1122 4.2.2.13: abort with RST when closing with unread RX data.
                if (s.rxCount > 0)
                {
                    immutable SegSend rstRes = sendSlotSegment(*s, TCP_RST | TCP_ACK,
                            s.sndNxt.raw, s.rcvNxt.raw, false, null, nowMs, txFrameBuf, flen);
                    if (emitSink !is null && rstRes != SegSend.sent)
                    {
                        deferCloseRst(tidx, TCP_RST | TCP_ACK, s.sndNxt.raw,
                                s.rcvNxt.raw, rstRes, nowMs);
                        return SocketError.ok;
                    }
                    txLen = flen;
                    releaseSlot(tidx);
                    return SocketError.ok;
                }
                // Ticket 2b0ac86a6b: the ring holds bytes that have not
                // reached the wire. A FIN at snd_nxt would jump ahead of
                // that data, and no flush path carries the bytes after
                // the state moves. Defer instead: keep the state, keep
                // the slot, arm the short pump timer, and let the flush
                // that drains the ring carry the FIN.
                if (!s.finSent && s.txCount > s.txSent)
                {
                    s.appClosed = true;
                    s.finPending = true;
                    s.osSockHandle = null;
                    s.tt_keep.clear();
                    s.persistIntvlMs = POSIX_FIN_PUMP_MS;
                    s.finPumpProbes = 0; // ticket cf59875abd: fresh budget
                    s.tt_persist.arm(nowMs + POSIX_FIN_PUMP_MS);
                    noteDeadline(nowMs + POSIX_FIN_PUMP_MS);
                    syncTimerBit(tidx);
                    return SocketError.ok;
                }
                if (!s.finSent)
                {
                    s.finSent = true;
                    sendSlotSegment(*s, TCP_FIN | TCP_ACK, s.sndNxt.raw,
                            s.rcvNxt.raw, false, null, nowMs, txFrameBuf, flen);
                    s.sndNxt = s.sndNxt.add(1);
                    txLen = flen;
                }
                s.state = s.state == TcpState.ESTABLISHED ? TcpState.FIN_WAIT_1 : TcpState.LAST_ACK;
                s.appClosed = true;
                s.osSockHandle = null;
                s.tt_keep.clear();
                s.tt_fin_wait_2.clear();
                s.tt_persist.clear();
                s.persistIntvlMs = 0;
                // Ticket cf59875abd: the FIN is on the wire and still
                // unacked. Arm the RTO clock so the retransmit path
                // re-emits it. The retry budget ends in dropTimedOut,
                // so one lost FIN no longer leaks the slot forever.
                if (!s.tt_rexmt.armed)
                {
                    armShimRexmt(s.tt_rexmt, RexmtMode.Rexmt, 0, nowMs);
                    noteDeadline(s.tt_rexmt.deadline);
                }
                syncTimerBit(tidx);
                return SocketError.ok;
            }
            if (s.state == TcpState.FIN_WAIT_1 || s.state == TcpState.FIN_WAIT_2
                    || s.state == TcpState.LAST_ACK || s.state == TcpState.CLOSING)
            {
                if (s.rxCount > 0)
                {
                    immutable SegSend rstRes = sendSlotSegment(*s, TCP_RST | TCP_ACK,
                            s.sndNxt.raw, s.rcvNxt.raw, false, null, nowMs, txFrameBuf, flen);
                    if (emitSink !is null && rstRes != SegSend.sent)
                    {
                        deferCloseRst(tidx, TCP_RST | TCP_ACK, s.sndNxt.raw,
                                s.rcvNxt.raw, rstRes, nowMs);
                        return SocketError.ok;
                    }
                    txLen = flen;
                    releaseSlot(tidx);
                    return SocketError.ok;
                }
                s.appClosed = true;
                s.osSockHandle = null;
                return SocketError.ok;
            }
            if (s.state == TcpState.SYN_SENT || s.state == TcpState.SYN_RECEIVED)
            {
                immutable SegSend rstRes = sendSlotSegment(*s, TCP_RST,
                        s.sndNxt.raw, 0, false, null, nowMs, txFrameBuf, flen);
                // Ticket d54f7295cf: a close during the handshake must
                // cancel it. Only a busy sink can still deliver the
                // abort reset, so only that case keeps the slot alive to
                // retry. An ARP or route failure means the frame cannot
                // leave: the SYN never reached the peer either, so no
                // peer holds state the reset would clear. Retrying it
                // kept the slot, its local port, and its ARP traffic
                // alive for POSIX_RST_RETRY_MAX retries after close.
                if (emitSink !is null && rstRes == SegSend.sinkBusy)
                {
                    deferCloseRst(tidx, TCP_RST, s.sndNxt.raw, 0, rstRes, nowMs);
                    return SocketError.ok;
                }
                txLen = flen;
            }
        }
        releaseSlot(tidx);
        return SocketError.ok;
    }

    /// shutdown(fd, SHUT_WR). Sends FIN (or defers it behind unsent TX bytes)
    /// while keeping the socket open for reads and later close().
    SocketError shutdownWrite(int fd, ulong nowMs, ubyte[] txFrameBuf, out size_t txLen)
    {
        txLen = 0;
        int tidx;
        if (!resolveTcp(fd, tidx))
            return SocketError.invalid;
        TcpSlot* s = &tslots[tidx];
        if (!s.hasPeer)
            return SocketError.invalid;
        if (s.finSent || s.finPending)
            return SocketError.ok;
        if (s.state == TcpState.ESTABLISHED || s.state == TcpState.CLOSE_WAIT)
        {
            if (s.txCount > s.txSent)
            {
                s.finPending = true;
                s.persistIntvlMs = POSIX_FIN_PUMP_MS;
                s.finPumpProbes = 0;
                s.tt_persist.arm(nowMs + POSIX_FIN_PUMP_MS);
                noteDeadline(nowMs + POSIX_FIN_PUMP_MS);
                syncTimerBit(tidx);
                markEvent(FD_TCP_BASE + tidx);
                return SocketError.ok;
            }
            size_t flen;
            s.finSent = true;
            sendSlotSegment(*s, TCP_FIN | TCP_ACK, s.sndNxt.raw, s.rcvNxt.raw,
                    false, null, nowMs, txFrameBuf, flen);
            s.sndNxt = s.sndNxt.add(1);
            txLen = flen;
            s.state = s.state == TcpState.ESTABLISHED ? TcpState.FIN_WAIT_1 : TcpState.LAST_ACK;
            s.tt_keep.clear();
            s.tt_persist.clear();
            s.persistIntvlMs = 0;
            if (!s.tt_rexmt.armed)
            {
                armShimRexmt(s.tt_rexmt, RexmtMode.Rexmt, 0, nowMs);
                noteDeadline(s.tt_rexmt.deadline);
            }
            syncTimerBit(tidx);
            markEvent(FD_TCP_BASE + tidx);
            return SocketError.ok;
        }
        if (s.state == TcpState.FIN_WAIT_1 || s.state == TcpState.FIN_WAIT_2
                || s.state == TcpState.LAST_ACK || s.state == TcpState.CLOSING
                || s.state == TcpState.TIME_WAIT)
            return SocketError.ok;
        return SocketError.invalid;
    }

    /// Readiness snapshot for poll/epoll shims. The query never
    /// consumes data. Bits: READY_READABLE (bytes, EOF, or a new
    /// child waiting), READY_WRITABLE (send or connect completion
    /// would proceed now), READY_ERROR (a sticky error; read it with
    /// softError, then close or reuse the descriptor). A closed or
    /// unknown descriptor reports 0.
    ubyte ready(int fd) const
    {
        int uidx;
        if (resolveUdp(fd, uidx))
        {
            const UdpSlot* u = &uslots[uidx];
            ubyte bits = READY_WRITABLE;
            if (u.endpointSlot >= 0 && udp_.queued(u.endpointSlot) > 0)
                bits |= READY_READABLE;
            return bits;
        }
        int tidx;
        if (!resolveTcp(fd, tidx))
            return 0;
        const TcpSlot* s = &tslots[tidx];
        ubyte bits = 0;
        if (s.softError != SocketError.ok)
            bits |= READY_READABLE | READY_ERROR; // drain the error
        else if ((s.state == TcpState.ESTABLISHED || s.state == TcpState.CLOSE_WAIT)
                && !s.finSent && !s.finPending && s.txCount < s.txRing.length)
            bits |= READY_WRITABLE; // send would buffer now
        if (s.rxCount > 0 || s.eofSeen)
            bits |= READY_READABLE;
        if (s.state == TcpState.LISTEN && s.blCount > 0)
            bits |= READY_READABLE;
        return bits;
    }

    /// Pending receive-queue byte count for fd (FFM v6 pending_bytes).
    /// TCP reports the bytes staged in its receive ring, the count
    /// FIONREAD answers with on Linux. UDP reports 0: the FFM ABI
    /// exposes no UDP socket. A closed or unknown descriptor reports
    /// -1. The query never consumes data.
    long rxPending(int fd) const
    {
        int uidx;
        if (resolveUdp(fd, uidx))
        {
            if (uslots[uidx].endpointSlot < 0)
                return 0;
            return cast(long) udp_.peekLength(uslots[uidx].endpointSlot);
        }
        int tidx;
        if (!resolveTcp(fd, tidx))
            return -1;
        return cast(long) tslots[tidx].rxCount;
    }

    /// Consume the unobserved readiness dips of one descriptor
    /// (ticket 1289ad1f34). send sets the TX dip when the ring sits at
    /// its bound. recv sets the RX dip when it drains the data. A
    /// wake pass takes both bits whether or not it replays: the pass
    /// either reports the edge or commits a snapshot that the next
    /// rise moves on its own.
    void takeWakeDip(int fd, out bool dipTx, out bool dipRx) @nogc nothrow
    {
        dipTx = false;
        dipRx = false;
        int uidx;
        if (resolveUdp(fd, uidx))
        {
            dipRx = uslots[uidx].wakeDipRx;
            uslots[uidx].wakeDipRx = false;
            return;
        }
        int tidx;
        if (resolveTcp(fd, tidx))
        {
            dipTx = tslots[tidx].wakeDipTx;
            tslots[tidx].wakeDipTx = false;
            dipRx = tslots[tidx].wakeDipRx;
            tslots[tidx].wakeDipRx = false;
        }
    }

    /// True when any descriptor carries an unconsumed wake transition.
    bool anyWakeEvents() const pure nothrow
    {
        return wakeCount > 0;
    }

    /// Next descriptor-local index with a wake bit at or after the
    /// cursor, or -1. The cursor advances for the caller.
    int nextWakeEvent(ref size_t cursor) const pure nothrow
    {
        immutable int li = nextBit(wakeBits, cast(int) cursor, NDESCRIPTORS);
        if (li >= 0)
            cursor = cast(size_t) li + 1;
        return li;
    }

    /// Consume one wake bit after its delta was delivered.
    void clearWakeEvent(int fdLocal) pure @nogc nothrow
    {
        if (fdLocal < 0 || fdLocal >= NDESCRIPTORS)
            return;
        immutable size_t w = cast(size_t) fdLocal >> 6;
        immutable ulong mask = 1UL << (cast(uint) fdLocal & 63u);
        if ((wakeBits[w] & mask) != 0)
        {
            wakeBits[w] &= ~mask;
            if (wakeCount > 0)
                wakeCount -= 1;
        }
    }

    /// True when the fd carries an app event nobody consumed yet.
    bool hasPendingEvent(int fd) const pure nothrow
    {
        immutable int li = fd - fdBase_;
        if (li < 0 || li >= NDESCRIPTORS)
            return false;
        return (appBits[cast(size_t) li >> 6] & (1UL << (cast(uint) li & 63u))) != 0;
    }

    /// Consume the app event of one fd. True when one was pending.
    bool takePendingEvent(int fd) pure @nogc nothrow
    {
        immutable int li = fd - fdBase_;
        if (li < 0 || li >= NDESCRIPTORS)
            return false;
        immutable size_t w = cast(size_t) li >> 6;
        immutable ulong mask = 1UL << (cast(uint) li & 63u);
        if ((appBits[w] & mask) == 0)
            return false;
        appBits[w] &= ~mask;
        if (appCount > 0)
            appCount -= 1;
        return true;
    }

    /// Next absolute fd with a pending app event at or after the
    /// cursor fd, or -1 (ticket 583967efd0 iteration helper).
    int nextPendingEvent(ref size_t cursor) const pure nothrow
    {
        immutable int from = cursor >= fdBase_ ? cast(int)(cursor - fdBase_) : 0;
        immutable int li = nextBit(appBits, from, NDESCRIPTORS);
        if (li < 0)
            return -1;
        cursor = fdBase_ + li + 1;
        return fdBase_ + li;
    }

    /// Slot generation of one descriptor-local index. Reused indices
    /// report a newer value than any snapshot taken before the reuse.
    uint fdGenOf(int fdLocal) const pure nothrow
    {
        if (fdLocal < 0 || fdLocal >= NDESCRIPTORS)
            return 0;
        return fdGen[fdLocal];
    }

    /// SO_ERROR: the sticky connection error (ok when none). Valid
    /// for open TCP descriptors; UDP never latches one in this
    /// release (ICMP errors stay with the ICMP layer).
    SocketError softError(int fd) const
    {
        int tidx;
        if (resolveTcp(fd, tidx))
            return tslots[tidx].softError;
        int uidx;
        if (resolveUdp(fd, uidx))
            return uslots[uidx].softError;
        return SocketError.ok;
    }

    /// Reads and clears SO_ERROR (POSIX getsockopt(SOL_SOCKET, SO_ERROR)).
    SocketError takeSoftError(int fd)
    {
        int tidx;
        if (resolveTcp(fd, tidx))
        {
            immutable SocketError e = tslots[tidx].softError;
            tslots[tidx].softError = SocketError.ok;
            return e;
        }
        int uidx;
        if (resolveUdp(fd, uidx))
        {
            immutable SocketError e = uslots[uidx].softError;
            uslots[uidx].softError = SocketError.ok;
            return e;
        }
        return SocketError.ok;
    }

    /// Marks the receive half closed (shutdown(fd, SHUT_RD)).
    SocketError shutdownRead(int fd)
    {
        int tidx;
        if (!resolveTcp(fd, tidx))
            return SocketError.invalid;
        TcpSlot* s = &tslots[tidx];
        if (!s.hasPeer)
            return SocketError.invalid;
        s.rxShutdown = true;
        s.eofSeen = true;
        markEvent(FD_TCP_BASE + tidx);
        return SocketError.ok;
    }

    /// True when fd names an open descriptor.
    bool isOpen(int fd) const
    {
        int a, b;
        return resolveUdp(fd, a) || resolveTcp(fd, b);
    }

    /// Connection state of an open TCP descriptor.
    bool stateOf(int fd, out TcpState st) const
    {
        int tidx;
        if (!resolveTcp(fd, tidx))
            return false;
        st = tslots[tidx].state;
        return true;
    }

    /// Completed-but-unaccepted connections queued on a listening
    /// descriptor; 0 for any other fd. Diagnostics: a listener whose
    /// backlog stays full while the app polls is the accept-path
    /// smoking gun. [Ticket 4cc35e1a32]
    size_t backlogOf(int fd) const
    {
        int tidx;
        if (!resolveTcp(fd, tidx))
            return 0;
        const TcpSlot* s = &tslots[tidx];
        return s.state == TcpState.LISTEN ? s.blCount : 0;
    }

    /// Local port of an open descriptor (0 before bind).
    ushort localPortOf(int fd) const
    {
        int a, b;
        if (resolveUdp(fd, a))
            return uslots[a].localPort;
        if (resolveTcp(fd, b))
            return tslots[b].localPort;
        return 0;
    }

    /// Local endpoint of an open descriptor. UDP reports its bound
    /// quad; TCP reports the quad set by bind or an implicit bind.
    /// Returns false for an unknown descriptor.
    bool localOf(int fd, out ubyte[4] localIp, out ushort localPort) const
    {
        int a, b;
        if (resolveUdp(fd, a))
        {
            localIp = uslots[a].localIp;
            localPort = uslots[a].localPort;
            return true;
        }
        if (resolveTcp(fd, b))
        {
            localIp = tslots[b].localIp;
            localPort = tslots[b].localPort;
            return true;
        }
        return false;
    }

    /// Peer endpoint of a descriptor that has a peer (a UDP socket
    /// after connect, a TCP socket that has sent or accepted traffic).
    /// Returns false when the descriptor is unknown or has no peer.
    bool peerOf(int fd, out ubyte[4] peerIp, out ushort peerPort) const
    {
        int a, b;
        if (resolveUdp(fd, a))
        {
            peerIp = uslots[a].peerIp;
            peerPort = uslots[a].peerPort;
            return uslots[a].hasPeer;
        }
        if (resolveTcp(fd, b))
        {
            peerIp = tslots[b].peerIp;
            peerPort = tslots[b].peerPort;
            return tslots[b].hasPeer;
        }
        return false;
    }

    /// Local IPv6 (or IPv4-mapped) endpoint of a descriptor.
    bool localOfV6(int fd, out ubyte[16] localIp6, out ushort localPort) const
    {
        int a, b;
        if (resolveUdp(fd, a))
        {
            localIp6 = uslots[a].isIpv6 ? uslots[a].localIp6
                : IpAddr.v4(uslots[a].localIp).toIpv4Mapped().asV6();
            localPort = uslots[a].localPort;
            return true;
        }
        if (resolveTcp(fd, b))
        {
            localIp6 = tslots[b].isIpv6 ? tslots[b].localIp6
                : IpAddr.v4(tslots[b].localIp).toIpv4Mapped().asV6();
            localPort = tslots[b].localPort;
            return true;
        }
        return false;
    }

    /// Peer IPv6 (or IPv4-mapped) endpoint of a connected descriptor.
    bool peerOfV6(int fd, out ubyte[16] peerIp6, out ushort peerPort) const
    {
        int a, b;
        if (resolveUdp(fd, a))
        {
            peerIp6 = uslots[a].peerIsIpv6 ? uslots[a].peerIp6
                : IpAddr.v4(uslots[a].peerIp).toIpv4Mapped().asV6();
            peerPort = uslots[a].peerPort;
            return uslots[a].hasPeer;
        }
        if (resolveTcp(fd, b))
        {
            peerIp6 = tslots[b].peerIsIpv6 ? tslots[b].peerIp6
                : IpAddr.v4(tslots[b].peerIp).toIpv4Mapped().asV6();
            peerPort = tslots[b].peerPort;
            return tslots[b].hasPeer;
        }
        return false;
    }

    /// True when the peer FIN arrived and all its bytes were reported.
    bool atEof(int fd) const
    {
        int tidx;
        return resolveTcp(fd, tidx) && tslots[tidx].eofSeen;
    }

    /// Sequence bookkeeping of an open TCP descriptor, for tests and
    /// diagnostics.
    bool seqOf(int fd, out uint iss, out uint sndUna, out uint sndNxt, out uint rcvNxt) const
    {
        int tidx;
        if (!resolveTcp(fd, tidx))
            return false;
        const TcpSlot* s = &tslots[tidx];
        iss = s.iss;
        sndUna = s.sndUna.raw;
        sndNxt = s.sndNxt.raw;
        rcvNxt = s.rcvNxt.raw;
        return true;
    }

    /// True when the slot at `fd` holds a delayed ACK that no emitted
    /// frame has carried yet (ticket 85f7fd8cdb). False for a bad fd.
    bool pendingAckOf(int fd) const
    {
        int tidx;
        if (!resolveTcp(fd, tidx))
            return false;
        return tslots[tidx].pendingAck;
    }

    /// Timer state of an open TCP descriptor, for tests and glue
    /// diagnostics. Returns false for a non-TCP or closed descriptor.
    bool timersOf(int fd, out ShimTimers t) const
    {
        int tidx;
        if (!resolveTcp(fd, tidx))
            return false;
        const TcpSlot* s = &tslots[tidx];
        t.rexmtArmed = s.tt_rexmt.armed;
        t.rexmtMode = s.tt_rexmt.mode;
        t.rexmtShift = s.tt_rexmt.shift;
        t.rexmtDeadline = s.tt_rexmt.deadline;
        t.persistArmed = s.tt_persist.armed;
        t.persistDeadline = s.tt_persist.deadline;
        t.keepArmed = s.tt_keep.armed;
        t.keepDeadline = s.tt_keep.deadline;
        t.keepProbes = s.keepProbes;
        t.delackArmed = s.tt_delack.armed;
        t.delackDeadline = s.tt_delack.deadline;
        t.finWait2Armed = s.tt_fin_wait_2.armed;
        t.finWait2Deadline = s.tt_fin_wait_2.deadline;
        t.connEstArmed = s.tt_conn_est.armed;
        t.connEstDeadline = s.tt_conn_est.deadline;
        t.pendingAck = s.pendingAck;
        return true;
    }

    /// Number of active ring pairs currently allocated from the slab.
    size_t activeRingsCount() const
    {
        return activeRings;
    }

    /// Number of active 2MSL TIME_WAIT entries.
    size_t timeWaitCount() const
    {
        return twActiveCount;
    }

    /// Returns the number of currently allocated TCP descriptors.
    size_t activeTcpCount() const pure
    {
        return tcpFree.activeCount();
    }

    /// Returns the number of currently allocated UDP descriptors.
    size_t activeUdpCount() const pure
    {
        return udpFree.activeCount();
    }

    /// Number of TCP slots with at least one armed timer.
    size_t activeTimersCount() const
    {
        return activeTimerCount;
    }

    /// Store an opaque OS socket handle inside an open descriptor slot.
    bool setOsSockHandle(int fd, void* handle)
    {
        int idx;
        if (resolveUdp(fd, idx))
        {
            immutable bool attached = handle !is null && uslots[idx].osSockHandle !is handle;
            uslots[idx].osSockHandle = handle;
            if (attached)
                markEvent(FD_UDP_BASE + idx);
            return true;
        }
        if (resolveTcp(fd, idx))
        {
            immutable bool attached = handle !is null && tslots[idx].osSockHandle !is handle;
            tslots[idx].osSockHandle = handle;
            if (attached)
                markEvent(FD_TCP_BASE + idx);
            return true;
        }
        return false;
    }

    /// Read the opaque OS socket handle stored on an open descriptor slot.
    void* osSockHandleOf(int fd) @trusted const
    {
        int idx;
        if (resolveUdp(fd, idx))
            return cast(void*) uslots[idx].osSockHandle;
        if (resolveTcp(fd, idx))
            return cast(void*) tslots[idx].osSockHandle;
        return null;
    }

    /// Number of completed connections waiting on a listener.
    size_t backlogWaiting(int fd) const
    {
        int tidx;
        if (!resolveTcp(fd, tidx) || tslots[tidx].state != TcpState.LISTEN)
            return 0;
        return tslots[tidx].blCount;
    }

    /// Mark connect attempts older than timeoutMs as timed out: each
    /// expired SYN-SENT slot latches SocketError.timeout, reports
    /// readable plus error readiness, and recv reports timeout.
    /// Returns the number of expired slots. (The model's tt_rexmtsyn
    /// timer stays with the trace path; tickTimers is the socket-level
    /// counterpart for interactive callers.)
    size_t connectTimeout(ulong nowMs, ulong timeoutMs)
    {
        size_t expired;
        foreach (i, ref s; tslots)
            if (s.used && s.state == TcpState.SYN_SENT && nowMs >= s.sinceMs + timeoutMs)
            {
                s.state = TcpState.CLOSED;
                s.softError = SocketError.timeout;
                detachWireConn(cast(int) i);
                clearSlotTimers(cast(int) i);
                markEvent(FD_TCP_BASE + cast(int) i);
                expired += 1;
            }
        return expired;
    }

    /// Timer tick entry point (ticket 30c78c23e2): advance the first
    /// armed socket timer whose deadline has reached the virtual clock at
    /// nowMs, scanning slots in descriptor order, and return after that
    /// one firing (ticket 56c8220c08). Every later firing waits for the
    /// next call, so concurrent expiries across slots never share one
    /// txFrameBuf and every emitted frame reaches the caller intact. Each
    /// firing either re-arms its timer in the future or tears the
    /// connection down, so a caller that loops on the same stamp drains
    /// all firings and then sees zero. The timer arms, per open TCP
    /// descriptor:
    ///   * RTO retransmit: resends the oldest unacked octets (SYN,
    ///     data) with the pinned BSD backoff list; model exhaustion
    ///     drops the connection with a latched SocketError.timeout.
    ///   * Connection establishment: an active connect expires after
    ///     TCPTV_KEEP_INIT with a latched SocketError.timeout.
    ///   * Zero-window persist: probes with an ACK while the peer
    ///     window stays closed; the interval doubles up to
    ///     POSIX_PERSIST_MAX_MS; an open window clears the timer and
    ///     flushes queued bytes.
    ///   * Keep-alive: probes an ESTABLISHED descriptor idle since
    ///     the last peer segment; POSIX_KEEP_PROBES_MAX unanswered
    ///     probes drop the connection with a latched timeout.
    /// Writes the frame the firing emitted into txFrameBuf and reports
    /// its length in txLen (0 when the firing wrote no frame). Returns 1
    /// when one firing was handled, 0 when none was due. Host tests pass
    /// the trace virtual clock; the Unikraft glue passes
    /// plat.unikraft.clock milliseconds.
    ///
    /// Idle polls cost O(1) (ticket 5b38339046): the cached lower bound
    /// nextTimerDeadlineMs and the TIME_WAIT head expireMs gate both the
    /// sweep and the slot scan. Only a scan can rebuild the cache, and a
    /// firing scan returns before the rebuild, so the next call scans
    /// once more and the drain loop stays intact.
    size_t tickTimers(ulong nowMs, ubyte[] txFrameBuf, out size_t txLen)
    {
        txLen = 0;
        // TIME_WAIT entries append in clock order, so the head carries
        // the earliest expireMs.
        immutable ulong nextTwExpireMs = twHead < 0 ? ulong.max : timeWaits[twHead].expireMs;
        if (nowMs >= nextTwExpireMs)
            sweepTimeWait(nowMs);
        if (udpPendingCount > 0)
            expireUdpPending(nowMs);
        if (stack6_ !is null)
        {
            size_t v6Len = stack6_.tickTimers(nowMs, txFrameBuf);
            if (v6Len > 0)
            {
                txLen = v6Len;
                return 1;
            }
        }
        if (nowMs < nextTimerDeadlineMs)
            return 0;
        if (activeTimerCount == 0)
        {
            nextTimerDeadlineMs = ulong.max;
            return 0;
        }
        ulong nextDeadline = ulong.max;
        foreach (w; 0 .. TIMER_WORDS)
        {
            ulong word = activeTimerBits[w];
            while (word != 0)
            {
                immutable uint bit = ctz64(word);
                immutable int idx = cast(int)((w << 6) | bit);
                word &= word - 1;
                if (idx >= MAX_TCP_SOCKETS)
                    continue;
                if (tickSlot(idx, nowMs, txFrameBuf, txLen) != 0)
                {
                    markEvent(FD_TCP_BASE + idx); // firing may move state or error
                    return 1;
                }
                const TcpSlot* s = &tslots[idx];
                if (s.used && s.state != TcpState.CLOSED)
                {
                    if (s.tt_rexmt.armed && s.tt_rexmt.deadline < nextDeadline)
                        nextDeadline = s.tt_rexmt.deadline;
                    if (s.tt_persist.armed && s.tt_persist.deadline < nextDeadline)
                        nextDeadline = s.tt_persist.deadline;
                    if (s.tt_keep.armed && s.tt_keep.deadline < nextDeadline)
                        nextDeadline = s.tt_keep.deadline;
                    if (s.tt_delack.armed && s.tt_delack.deadline < nextDeadline)
                        nextDeadline = s.tt_delack.deadline;
                    if (s.tt_fin_wait_2.armed && s.tt_fin_wait_2.deadline < nextDeadline)
                        nextDeadline = s.tt_fin_wait_2.deadline;
                    if (s.tt_conn_est.armed && s.tt_conn_est.deadline < nextDeadline)
                        nextDeadline = s.tt_conn_est.deadline;
                }
            }
        }
        nextTimerDeadlineMs = nextDeadline;
        return 0;
    }

    /// Consume one received Ethernet frame: dispatch it through
    /// Ipv4Stack.receiveFrame, then the UDP endpoint or the TCP socket
    /// input. Writes at most one reply frame (ARP/ICMP replies,
    /// handshake segments, data ACKs) into txFrameBuf and reports its
    /// length, 0 when nothing was written. A host loopback test feeds
    /// the returned frame and every emitted request frame back here.
    /// hwCsumValid reports a frame the device hardware-validated; the
    /// IPv4 header and TCP pseudo-header verifies then become redundant
    /// (ticket f68a61f8b4). Without it the software verifies stay.
    private void markUdpEndpointEvent(int epSlot)
    {
        if (epSlot < 0)
            return;
        if (epSlot < MAX_UDP_SOCKETS && uslots[epSlot].used
                && uslots[epSlot].endpointSlot == epSlot)
        {
            markEvent(FD_UDP_BASE + epSlot);
            return;
        }
        foreach (i; 0 .. MAX_UDP_SOCKETS)
        {
            if (uslots[i].used && uslots[i].endpointSlot == epSlot)
            {
                markEvent(FD_UDP_BASE + cast(int) i);
                return;
            }
        }
    }

    size_t ingest(const(ubyte)[] rxFrame, ulong nowMs, ubyte[] txFrameBuf,
            const bool hwCsumValid = false)
    {
        txSeedPending = false;
        txGsoPending = false;
        txGsoSize = 0;
        if (stack6_ !is null && rxFrame.length >= ETH_HLEN
                && rxFrame[12] == 0x86 && rxFrame[13] == 0xDD)
        {
            immutable uint ndpGen0 = stack6_.ndp.generation();
            Ipv6DispatchResult d6 = stack6_.receiveFrame(rxFrame, nowMs, txFrameBuf, hwCsumValid);
            // Ticket ee381e295a: this frame can resolve a neighbor a
            // waiting v6 SYN needs. Pull those handshakes' retransmit
            // clocks, like the ARP pull below.
            armResolvedOpens6(nowMs);
            if (stack6_.ndp.generation() != ndpGen0 && udpPendingCount > 0)
                udpPendingReady = true;
            if (d6.event == Ipv6RxEvent.deliverUdp)
            {
                auto r6 = udp_.receiveV6(*stack6_, d6, rxFrame, nowMs, txFrameBuf);
                if (r6.socketIndex >= 0)
                    markUdpEndpointEvent(r6.socketIndex);
                return r6.icmpTx ? r6.txLen : 0;
            }
            if (d6.event == Ipv6RxEvent.deliverTcp)
                return handleTcpV6(d6, nowMs, txFrameBuf);
            if ((d6.event == Ipv6RxEvent.icmpv6ErrorRecv
                    || d6.event == Ipv6RxEvent.pmtuUpdated)
                    && d6.icmpResult.origProtocol == IPPROTO_UDP)
            {
                immutable int ep = udp_.findConnectedV6(d6.icmpResult.origSrcPort,
                        d6.icmpResult.origDstIp, d6.icmpResult.origDstPort);
                if (ep >= 0)
                {
                    SocketError err = SocketError.ok;
                    if (d6.event == Ipv6RxEvent.pmtuUpdated
                            || (d6.icmpResult.errorType == 2 && d6.icmpResult.errorCode == 0))
                        err = SocketError.messageTooBig;
                    else if (d6.icmpResult.errorType == 1 && d6.icmpResult.errorCode == 4)
                        err = SocketError.connRefused;
                    if (err != SocketError.ok)
                    {
                        foreach (i, ref u; uslots)
                        {
                            if (u.used && u.endpointSlot == ep)
                            {
                                u.softError = err;
                                markEvent(FD_UDP_BASE + cast(int) i);
                                break;
                            }
                        }
                    }
                }
            }
            return d6.txLen;
        }
        // Ticket caf8f79b52: this frame can resolve a neighbor that a
        // waiting SYN needs (an answer, or a request that teaches the
        // sender). When the cache moved, pull those handshakes'
        // retransmit clocks to the next tick.
        immutable uint arpGen0 = stack_.arp.generation();
        Ipv4DispatchResult dres = stack_.receiveFrame(rxFrame, nowMs, txFrameBuf, hwCsumValid);
        if (stack_.arp.generation() != arpGen0)
        {
            armResolvedOpens(nowMs);
            if (udpPendingCount > 0)
                udpPendingReady = true;
        }
        if (dres.event == Ipv4RxEvent.deliverUdp)
        {
            auto r = udp_.receive(*stack_, rxFrame, dres, nowMs, txFrameBuf);
            if (r.socketIndex >= 0)
                markUdpEndpointEvent(r.socketIndex); // the queue may have grown
            return (r.icmpTx || r.quicRetryTx) ? r.txLen : 0;
        }
        if (dres.event == Ipv4RxEvent.deliverTcp)
            return handleTcp(dres, nowMs, txFrameBuf);
        if ((dres.event == Ipv4RxEvent.icmpErrorRecv || dres.event == Ipv4RxEvent.pmtuUpdated)
                && dres.icmpResult.origProtocol == IPPROTO_UDP)
        {
            immutable int ep = udp_.findConnected(dres.icmpResult.origSrcPort,
                    dres.icmpResult.origDstIp, dres.icmpResult.origDstPort);
            if (ep >= 0)
            {
                SocketError err = SocketError.ok;
                if (dres.event == Ipv4RxEvent.pmtuUpdated
                        || (dres.icmpResult.errorType == 3 && dres.icmpResult.errorCode == 4))
                    err = SocketError.messageTooBig;
                else if (dres.icmpResult.errorType == 3 && dres.icmpResult.errorCode == 3)
                    err = SocketError.connRefused;
                if (err != SocketError.ok)
                {
                    foreach (i, ref u; uslots)
                    {
                        if (u.used && u.endpointSlot == ep)
                        {
                            u.softError = err;
                            markEvent(FD_UDP_BASE + cast(int) i);
                            break;
                        }
                    }
                }
            }
        }
        return dres.txLen;
    }

    // -- private helpers ------------------------------------------------

    private bool resolveUdp(int fd, out int idx) const
    {
        if (fd < fdBase_)
        {
            idx = -1;
            return false;
        }
        idx = (fd - fdBase_) - FD_UDP_BASE;
        return idx >= 0 && idx < MAX_UDP_SOCKETS && uslots[idx].used;
    }

    private bool resolveTcp(int fd, out int idx) const
    {
        if (fd < fdBase_)
        {
            idx = -1;
            return false;
        }
        idx = (fd - fdBase_) - FD_TCP_BASE;
        return idx >= 0 && idx < MAX_TCP_SOCKETS && tslots[idx].used && !tslots[idx].appClosed;
    }

    /// Mark one descriptor-local slot as event-bearing on both masks.
    /// Idempotent. See wakeBits and appBits.
    private void markEvent(int fdLocal) pure @nogc nothrow
    {
        if (fdLocal < 0 || fdLocal >= NDESCRIPTORS)
            return;
        immutable size_t w = cast(size_t) fdLocal >> 6;
        immutable ulong mask = 1UL << (cast(uint) fdLocal & 63u);
        if ((wakeBits[w] & mask) == 0)
        {
            wakeBits[w] |= mask;
            wakeCount += 1;
        }
        if ((appBits[w] & mask) == 0)
        {
            appBits[w] |= mask;
            appCount += 1;
        }
    }

    /// Next set bit in one mask at or after the cursor, or -1.
    private static int nextBit(const scope ulong[] bits, int from, int limit) pure @nogc nothrow
    {
        while (from < limit)
        {
            immutable size_t w = cast(size_t) from >> 6;
            immutable uint lane = cast(uint) from & 63u;
            ulong word = bits[w] & (~0UL << lane);
            while (word != 0)
            {
                immutable int idx = cast(int)(w << 6) + cast(int) ctz64(word);
                if (idx < limit)
                    return idx;
                return -1;
            }
            from = cast(int)((w + 1) << 6);
        }
        return -1;
    }

    private static uint ctz64(ulong x) pure @nogc nothrow
    {
        if (x == 0)
            return 64;
        uint n = 0;
        if ((x & 0x0000_0000_FFFF_FFFFUL) == 0)
        {
            n += 32;
            x >>= 32;
        }
        if ((x & 0x0000_0000_0000_FFFFUL) == 0)
        {
            n += 16;
            x >>= 16;
        }
        if ((x & 0x0000_0000_0000_00FFUL) == 0)
        {
            n += 8;
            x >>= 8;
        }
        if ((x & 0x0000_0000_0000_000FUL) == 0)
        {
            n += 4;
            x >>= 4;
        }
        if ((x & 0x0000_0000_0000_0003UL) == 0)
        {
            n += 2;
            x >>= 2;
        }
        if ((x & 0x0000_0000_0000_0001UL) == 0)
            n += 1;
        return n;
    }

    /// Lower the cached deadline when one arm asks for an earlier
    /// expiry. One compare; safe on every timer arm site. See
    /// nextTimerDeadlineMs.
    private void noteDeadline(ulong deadline) pure @nogc nothrow
    {
        if (deadline < nextTimerDeadlineMs)
            nextTimerDeadlineMs = deadline;
    }

    /// Arm or refresh the FIN_WAIT_2 max-idle timer. The pinned TCP rule
    /// resets this timer on every received segment in FIN_WAIT_2.
    private void armFinWait2(ref TcpSlot s, int idx, ulong nowMs) pure @nogc nothrow
    {
        s.tt_fin_wait_2.arm(nowMs + POSIX_FIN_WAIT_2_MAXIDLE_MS);
        noteDeadline(s.tt_fin_wait_2.deadline);
        syncTimerBit(idx);
    }

    private void syncTimerBit(int idx) pure @nogc nothrow
    {
        if (idx < 0 || idx >= MAX_TCP_SOCKETS)
            return;
        const TcpSlot* s = &tslots[idx];
        immutable bool want = s.used && s.state != TcpState.CLOSED
            && (s.tt_rexmt.armed || s.tt_persist.armed || s.tt_keep.armed
                    || s.tt_delack.armed || s.tt_fin_wait_2.armed
                    || s.tt_conn_est.armed || s.rxWindowDirty);
        immutable size_t w = cast(size_t) idx >> 6;
        immutable ulong mask = 1UL << (cast(uint) idx & 63u);
        immutable bool had = (activeTimerBits[w] & mask) != 0;
        if (want && !had)
        {
            activeTimerBits[w] |= mask;
            activeTimerCount += 1;
        }
        else if (!want && had)
        {
            activeTimerBits[w] &= ~mask;
            activeTimerCount -= 1;
        }
    }

    private void clearTimerBit(int idx) pure @nogc nothrow
    {
        if (idx < 0 || idx >= MAX_TCP_SOCKETS)
            return;
        immutable size_t w = cast(size_t) idx >> 6;
        immutable ulong mask = 1UL << (cast(uint) idx & 63u);
        if ((activeTimerBits[w] & mask) != 0)
        {
            activeTimerBits[w] &= ~mask;
            activeTimerCount -= 1;
        }
    }

    private static FlowTuple connKey(const ref ubyte[4] localIp, ushort localPort,
            const ref ubyte[4] peerIp, ushort peerPort) pure @nogc nothrow
    {
        return FlowTuple.fromBytes(localIp, localPort, peerIp, peerPort, IPPROTO_TCP);
    }

    private static FlowTuple connKey6(const ref ubyte[16] localIp6,
            ushort localPort, const ref ubyte[16] peerIp6, ushort peerPort) pure @nogc nothrow
    {
        return FlowTuple.fromV6Bytes(localIp6, localPort, peerIp6, peerPort, IPPROTO_TCP);
    }

    private static FlowTuple listenKey(const ref ubyte[4] localIp, ushort localPort) pure @nogc nothrow
    {
        static immutable ubyte[4] zeroIp = [0, 0, 0, 0];
        return FlowTuple.fromBytes(localIp, localPort, zeroIp, 0, IPPROTO_TCP);
    }

    private static FlowTuple listenKey6(const ref ubyte[16] localIp6, ushort localPort) pure @nogc nothrow
    {
        static immutable ubyte[16] zeroIp6;
        return FlowTuple.fromV6Bytes(localIp6, localPort, zeroIp6, 0, IPPROTO_TCP);
    }

    private static FlowTuple portKey(ushort port) pure @nogc nothrow
    {
        return FlowTuple(0, 0, port, 0, 0);
    }

    private void addPortRef(ushort port) pure @nogc nothrow
    {
        if (port == 0)
            return;
        FlowTuple k = portKey(port);
        uint cnt;
        if (portRefMap.lookup(k, cnt))
            portRefMap.insert(k, cnt + 1);
        else
            portRefMap.insert(k, 1);
    }

    private void remPortRef(ushort port) pure @nogc nothrow
    {
        if (port == 0)
            return;
        FlowTuple k = portKey(port);
        uint cnt;
        if (!portRefMap.lookup(k, cnt))
            return;
        if (cnt <= 1)
            portRefMap.remove(k);
        else
            portRefMap.insert(k, cnt - 1);
    }

    private int findFreeTcpIdx()
    {
        immutable int i = tcpFree.alloc();
        if (i >= 0)
        {
            fdGen[FD_TCP_BASE + i] += 1;
            markEvent(FD_TCP_BASE + i); // the index is a fresh session
        }
        return i;
    }

    private bool acquireBacklog(ref TcpSlot s)
    {
        if (s.backlogIdx >= 0)
            return true;
        immutable int i = backlogFree.alloc();
        if (i < 0)
            return false;
        s.backlogIdx = i;
        s.backlog = listenBacklogSlab[i][];
        s.blHead = 0;
        s.blCount = 0;
        return true;
    }

    private void releaseBacklog(ref TcpSlot s)
    {
        if (s.backlogIdx >= 0 && s.backlogIdx < cast(int) MAX_LISTENERS)
            backlogFree.release(s.backlogIdx);
        s.backlogIdx = -1;
        s.backlog = null;
        s.blHead = 0;
        s.blCount = 0;
    }

    private bool acquireRings(ref TcpSlot s)
    {
        if (s.ringIdx >= 0)
            return true;
        immutable size_t rbytes = effectiveRingBytes();
        if (extRingBytes > 0)
        {
            immutable int i = ringFree.alloc();
            if (i < 0)
                return false;
            activeRings += 1;
            s.ringIdx = i;
            immutable size_t start = cast(size_t) i * rbytes;
            s.txRing = extTxSlab[start .. start + rbytes];
            s.rxRing = extRxSlab[start .. start + rbytes];
        }
        else static if (!L.externalRings)
        {
            immutable int i = ringFree.alloc();
            if (i < 0)
                return false;
            activeRings += 1;
            s.ringIdx = i;
            immutable size_t txStart = cast(size_t) i * TX_RING_BYTES;
            immutable size_t rxStart = cast(size_t) i * RX_RING_BYTES;
            s.txRing = txSlab[txStart .. txStart + TX_RING_BYTES];
            s.rxRing = rxSlab[rxStart .. rxStart + RX_RING_BYTES];
        }
        else
        {
            return false;
        }
        s.txHead = 0;
        s.txCount = 0;
        s.txSent = 0;
        s.rxHead = 0;
        s.rxCount = 0;
        return true;
    }

    private void releaseRings(ref TcpSlot s)
    {
        if (s.ringIdx >= 0 && s.ringIdx < MAX_TCP_SOCKETS)
        {
            ringFree.release(s.ringIdx);
            if (activeRings > 0)
                activeRings -= 1;
        }
        s.ringIdx = -1;
        s.txRing = null;
        s.rxRing = null;
        s.txHead = 0;
        s.txCount = 0;
        s.txSent = 0;
        s.rxHead = 0;
        s.rxCount = 0;
    }

    /// Remove tidx from tcpConnMap only when the entry still points to tidx.
    /// A detached TIME_WAIT or CLOSED slot must not remove a newer connection
    /// that reused the same 4-tuple.
    private void detachWireConn(int tidx)
    {
        if (tidx < 0 || tidx >= MAX_TCP_SOCKETS)
            return;
        TcpSlot* s = &tslots[tidx];
        if (!s.hasPeer)
            return;
        FlowTuple key = s.peerIsIpv6 ? connKey6(s.localIp6, s.localPort,
                s.peerIp6, s.peerPort) : connKey(s.localIp, s.localPort, s.peerIp, s.peerPort);
        int cur;
        if (tcpConnMap.lookup(key, cur) && cur == tidx)
            tcpConnMap.remove(key);
    }

    /// Clear all protocol timers and deferred TX/ACK flags for one slot.
    private void clearSlotTimers(int tidx)
    {
        if (tidx < 0 || tidx >= MAX_TCP_SOCKETS)
            return;
        TcpSlot* s = &tslots[tidx];
        s.tt_rexmt.clear();
        s.tt_persist.clear();
        s.tt_keep.clear();
        s.tt_delack.clear();
        s.tt_fin_wait_2.clear();
        s.tt_conn_est.clear();
        s.pendingAck = false;
        s.delackSegs = 0;
        s.synBusyRetry = false;
        s.sinkBusyActive = false;
        s.sinkBusySinceMs = 0;
        s.finPending = false;
        s.rxWindowDirty = false;
        syncTimerBit(tidx);
    }

    /// Clear the terminal bookkeeping of a finished dial so a repeat
    /// connect() on the same endpoint starts a fresh handshake, like
    /// Linux (ticket a442a57094). The slot keeps its descriptor, its
    /// ring, and its local port, like the kernel socket keeps its
    /// source port across a connect retry. The connect init re-arms
    /// the sequence space, the retransmit clock, and the active-open
    /// budget. Caller holds a CLOSED slot whose dial ended in a sticky
    /// error (a refused or timed-out active open).
    private void resetSpentDial(int tidx)
    {
        TcpSlot* s = &tslots[tidx];
        detachWireConn(tidx); // defensive: drop any stale map entry
        s.hasPeer = false;
        s.softError = SocketError.ok;
        s.synAcked = false;
        s.eofSeen = false;
        s.closeWaitSend = false;
        s.rstPending = false;
        s.rstTimeoutClose = false;
        s.rstRetries = 0;
        s.listenerChildCloseRst = false;
        s.keepProbes = 0;
        s.finPumpProbes = 0;
        s.txRetryProbes = 0;
        s.persistIntvlMs = 0;
        s.rxHead = 0;
        s.rxCount = 0;
        s.txHead = 0;
        s.txCount = 0;
        s.txSent = 0;
        s.ndpAwaitResolve = false;
        s.tfoClientActive = false;
        s.tfoClientRequest = false;
        s.tfoClientCookie = s.tfoClientCookie.init;
        s.tfoClientCookieLen = 0;
        s.tfoSynDataLen = 0;
        s.tfoSynNeverSent = false;
        s.tfoFallbackDone = false;
        clearSlotTimers(tidx);
    }

    /// Pull the retransmit clock of every active open forward when the
    /// ARP cache changed during an ingested frame. An ARP answer (or a
    /// request from the peer) can resolve the neighbor a SYN waits on;
    /// Linux re-sends that SYN right away, while the shim clock would
    /// otherwise hold it to the base retransmit second. The next timer
    /// pass retransmits the SYN through the normal path. SYN-only by
    /// design: payload slots resume when their own ACK or persist
    /// clock fires, and a data retransmit would not fit one frame.
    /// [Ticket caf8f79b52]
    private void armResolvedOpens(ulong nowMs)
    {
        if (stack_ is null)
            return;
        immutable ulong next = nowMs + 1;
        foreach (tidx; 0 .. MAX_TCP_SOCKETS)
        {
            TcpSlot* s = &tslots[tidx];
            if (!s.used || s.state != TcpState.SYN_SENT || s.peerIsIpv6
                    || !s.tt_rexmt.armed || s.tt_rexmt.deadline <= next)
                continue;
            ubyte[6] mac;
            ulong untilMs;
            if (!stack_.nextHopMac(s.peerIp, nowMs, mac, untilMs))
                continue;
            s.tt_rexmt.deadline = next;
            noteDeadline(next);
            syncTimerBit(tidx);
        }
    }

    /// NDP twin of armResolvedOpens for true IPv6 dials (ticket
    /// ee381e295a). A Neighbor Advertisement can resolve the peer a
    /// held v6 SYN waits on. Pull that handshake's retransmit clock
    /// to the next tick, once, when the neighbor becomes usable. The
    /// ndpAwaitResolve latch makes the pull edge-triggered.
    private void armResolvedOpens6(ulong nowMs)
    {
        if (stack6_ is null)
            return;
        immutable ulong next = nowMs + 1;
        foreach (tidx; 0 .. MAX_TCP_SOCKETS)
        {
            TcpSlot* s = &tslots[tidx];
            if (!s.used || s.state != TcpState.SYN_SENT || !s.peerIsIpv6
                    || !s.ndpAwaitResolve || !s.tt_rexmt.armed || s.tt_rexmt.deadline <= next)
                continue;
            if (!stack6_.ndp.hasUsableNeighbor(s.peerIp6))
                continue;
            s.ndpAwaitResolve = false;
            s.tt_rexmt.deadline = next;
            noteDeadline(next);
            syncTimerBit(tidx);
        }
    }

    /// Number of UDP datagrams currently held waiting on ARP/NDP.
    size_t udpPendingTxCount() const pure
    {
        return udpPendingCount;
    }

    /// True when ARP or NDP moved and held UDP datagrams should be retried.
    bool hasUdpPendingReady() const pure
    {
        return udpPendingReady && udpPendingCount > 0;
    }

    /// Queues one UDP datagram for replay once its neighbor resolves.
    private bool queueUdpPending(bool isIpv6, int endpointSlot, const ref ubyte[4] dstIp,
            const ref ubyte[16] dstIp6, ushort dstPort, const(ubyte)[] data,
            ulong nowMs, ubyte tos = 0, ubyte ttl = 0, bool bypassPmtu = false)
    {
        if (endpointSlot < 0 || data.length > UDP_MAX_DATAGRAM)
            return false;
        foreach (ref e; udpPendingTx)
        {
            if (e.active)
                continue;
            e.active = true;
            e.isIpv6 = isIpv6;
            e.bypassPmtu = bypassPmtu;
            e.tos = tos;
            e.ttl = ttl;
            e.endpointSlot = endpointSlot;
            e.dstPort = dstPort;
            e.dstIp = dstIp;
            e.dstIp6 = dstIp6;
            e.queuedMs = nowMs;
            e.length = data.length;
            if (data.length > 0)
                e.data[0 .. data.length] = data[];
            udpPendingCount += 1;
            return true;
        }
        return false;
    }

    /// Cancels all held UDP datagrams belonging to `endpointSlot`.
    private void cancelUdpPending(int endpointSlot)
    {
        if (udpPendingCount == 0 || endpointSlot < 0)
            return;
        foreach (ref e; udpPendingTx)
        {
            if (e.active && e.endpointSlot == endpointSlot)
            {
                e.active = false;
                udpPendingCount -= 1;
            }
        }
    }

    /// Expires held UDP datagrams older than UDP_PENDING_TX_TTL_MS.
    private void expireUdpPending(ulong nowMs)
    {
        foreach (ref e; udpPendingTx)
        {
            if (e.active && nowMs >= e.queuedMs && (nowMs - e.queuedMs) >= UDP_PENDING_TX_TTL_MS)
            {
                e.active = false;
                udpPendingCount -= 1;
            }
        }
        if (udpPendingCount == 0)
            udpPendingReady = false;
    }

    /// Replays one held UDP datagram whose neighbor has resolved. Returns
    /// true when a frame was written to `txFrameBuf`. [Ticket 8ed5a0d3cc]
    bool flushOneUdpPending(ulong nowMs, ubyte[] txFrameBuf, out size_t txLen)
    {
        txLen = 0;
        if (udpPendingCount == 0)
        {
            udpPendingReady = false;
            return false;
        }
        expireUdpPending(nowMs);
        foreach (ref e; udpPendingTx)
        {
            if (!e.active)
                continue;
            bool pending = false;
            bool ok = false;
            size_t flen = 0;
            if (e.isIpv6)
            {
                if (stack6_ !is null)
                    ok = udp_.sendV6(*stack6_, e.endpointSlot, e.dstIp6,
                            e.dstPort, e.data[0 .. e.length], nowMs, txFrameBuf,
                            flen, pending, e.tos, e.ttl, e.bypassPmtu);
            }
            else if (stack_ !is null)
            {
                ok = udp_.send(*stack_, e.endpointSlot, e.dstIp, e.dstPort,
                        e.data[0 .. e.length], nowMs, txFrameBuf, flen, pending,
                        e.tos, e.ttl, e.bypassPmtu);
            }
            if (ok && flen > 0)
            {
                e.active = false;
                udpPendingCount -= 1;
                if (udpPendingCount == 0)
                    udpPendingReady = false;
                txLen = flen;
                txSeedPending = e.isIpv6 ? (stack6_ !is null
                        && stack6_.config.txChecksumOffload) : (stack_ !is null
                        && stack_.config.txChecksumOffload);
                return true;
            }
            if (!pending)
            {
                // Permanent failure (e.g. route removed or over PMTU): drop it.
                e.active = false;
                udpPendingCount -= 1;
            }
        }
        // No held datagram could send yet; wait for the next ARP/NDP update.
        udpPendingReady = false;
        return false;
    }

    private void releaseSlot(int tidx)
    {
        if (tidx < 0 || tidx >= MAX_TCP_SOCKETS)
            return;
        TcpSlot* s = &tslots[tidx];
        if (!s.used)
            return;
        markEvent(FD_TCP_BASE + tidx); // the fd stops resolving
        detachWireConn(tidx);
        if (s.state == TcpState.LISTEN)
        {
            if (s.isIpv6)
                tcpListenMap.remove(listenKey6(s.localIp6, s.localPort));
            if (!s.isIpv6 || !s.v6Only)
                tcpListenMap.remove(listenKey(s.localIp, s.localPort));
        }
        if (s.localPort != 0)
            remPortRef(s.localPort);
        clearTimerBit(tidx);
        if (tcp_ !is null)
            tcp_.resetSlot(cast(uint) tidx);
        releaseBacklog(*s);
        releaseRings(*s);
        *s = TcpSlot.init;
        tcpFree.release(tidx);
    }

    private bool tcpPortTaken(ushort port) const
    {
        if (port == 0)
            return false;
        uint cnt;
        return portRefMap.lookup(portKey(port), cnt) && cnt > 0;
    }

    private ushort pickTcpPort()
    {
        enum uint RANGE = POSIX_TCP_EPHEMERAL_LAST - POSIX_TCP_EPHEMERAL_FIRST + 1;
        foreach (step; 0 .. RANGE)
        {
            ushort port = nextEphemeral;
            nextEphemeral = port == POSIX_TCP_EPHEMERAL_LAST ? POSIX_TCP_EPHEMERAL_FIRST : cast(
                    ushort)(port + 1);
            if (!tcpPortTaken(port))
                return port;
        }
        return 0;
    }

    private ushort pickSteeredTcpPort(const ref ubyte[4] localIp,
            const ref ubyte[4] peerIp, ushort peerPort)
    {
        if (steerCfg_.mode == FlowSteerMode.hardwareRss)
            return pickTcpPort();
        ubyte[4] srcIp = localIp;
        if (isWildcardIp(srcIp) && stack_ !is null)
            srcIp = stack_.config.localIp;
        enum uint RANGE = POSIX_TCP_EPHEMERAL_LAST - POSIX_TCP_EPHEMERAL_FIRST + 1;
        foreach (_; 0 .. RANGE)
        {
            ushort port = nextEphemeral;
            nextEphemeral = port == POSIX_TCP_EPHEMERAL_LAST ? POSIX_TCP_EPHEMERAL_FIRST : cast(
                    ushort)(port + 1);
            if (tcpPortTaken(port))
                continue;
            if (shardForDirectionalFlow(peerIp, peerPort, srcIp, port,
                    IPPROTO_TCP, shardCount_, steerCfg_) == shardId_)
                return port;
        }
        return 0;
    }

    private int bindUdpImplicit(ref UdpSlot u, const ref ubyte[4] peerIp, ushort peerPort)
    {
        if (shardCount_ <= 1 || steerCfg_.mode == FlowSteerMode.hardwareRss)
        {
            immutable int slot = udp_.bind(0);
            if (slot >= 0)
            {
                u.endpointSlot = slot;
                u.localPort = udp_.localPortAt(slot);
            }
            return slot;
        }
        ubyte[4] srcIp = u.localIp;
        if (isWildcardIp(srcIp) && stack_ !is null)
            srcIp = stack_.config.localIp;
        ushort firstChosen = 0;
        foreach (attempt; 0 .. udp_.MAX_SOCKETS + 1)
        {
            ushort chosen = pickSteeredEphemeralPortWithConfig(srcIp, peerIp,
                    peerPort, IPPROTO_UDP, shardId_, shardCount_,
                    nextUdpEphemeral, UDP_EPHEMERAL_FIRST, UDP_EPHEMERAL_LAST, steerCfg_);
            if (chosen == 0)
                return -1;
            nextUdpEphemeral = chosen == UDP_EPHEMERAL_LAST ? UDP_EPHEMERAL_FIRST : cast(
                    ushort)(chosen + 1);
            if (attempt == 0)
                firstChosen = chosen;
            else if (chosen == firstChosen)
                return -1;
            if (udp_.boundIndexFor(chosen) >= 0)
                continue;
            immutable int slot = udp_.bind(chosen);
            if (slot >= 0)
            {
                u.endpointSlot = slot;
                u.localPort = udp_.localPortAt(slot);
            }
            return slot;
        }
        return -1;
    }

    /// RFC 1948 keyed initial sequence numbers (ticket 3d4afcaed1).
    /// With an installed policy key the number comes from SipHash-2-4
    /// over the 4-tuple and the rotating key epoch. Without a policy or
    /// an active key the legacy counter step of 1000 stays, so offline
    /// trace replay and keyless host tests keep their exact values.
    private uint keyedIss(const FlowTuple tuple, ulong nowMs)
    {
        uint isn;
        if (policy_ !is null && generateKeyedIsn(*policy_, tuple, nowMs, isn))
            return isn;
        issCounter += 1000;
        return issCounter;
    }

    private ModelSockState makeModelSockState(ref TcpSlot s, ulong nowMs, bool probe) const
    {
        ubyte[4] srcIp = s.localIp;
        if (isWildcardIp(srcIp) && stack_ !is null)
            srcIp = stack_.config.localIp;
        ModelSockState q;
        q.localIp = srcIp;
        q.peerIp = s.peerIp;
        q.netmask = stack_ !is null ? stack_.config.netmask : cast(ubyte[4])[
            255, 255, 255, 0
        ];
        q.localPort = s.localPort;
        q.peerPort = s.peerPort;
        q.iss = s.iss;
        q.sndUna = s.sndUna.raw;
        q.sndNxt = s.sndNxt.raw;
        q.sndWnd = s.sndWnd;
        q.rcvNxt = s.rcvNxt.raw;
        q.rcvBuf = toExact!uint(s.rxRing.length);
        q.rcvWnd = toExact!uint(s.rxRing.length > s.rxCount
                ? subExact(s.rxRing.length, s.rxCount) : 0);
        q.tMaxseg = POSIX_TCP_MSS;
        q.nowMs = nowMs;
        // The ring content from snd_una on: octets in flight plus
        // unsent octets (advanceAck moves the ring head with sndUna).
        // The slices cross to the bridge in ring order; a wrapped run
        // crosses as the pair (head part, wrap part). No staging copy:
        // the guest stack must stay small (ticket 531cc82d4b).
        if (s.txRing.length > 0)
        {
            if (s.txHead + s.txCount <= s.txRing.length)
                q.sndq = s.txRing[s.txHead .. s.txHead + s.txCount];
            else
            {
                q.sndq = s.txRing[s.txHead .. $];
                q.sndq2 = s.txRing[0 .. s.txHead + s.txCount - s.txRing.length];
            }
        }
        q.probe = probe;
        // A Fast Open child (ticket 2fea09befc) can queue send bytes
        // while its SYN,ACK is still unacknowledged. The model numbers
        // the sendq from snd_una and drops the in-flight prefix, so
        // its octet zero is the SYN octet. The child ring starts at
        // the first data byte. Prepend one placeholder octet for the
        // SYN to align both sides. A wrapped child ring would need a
        // third sendq part, so the caller declines the model for that
        // shape and reads the run off the ring directly.
        if (!s.synAcked && q.sndq.length > 0 && q.sndq2.length == 0)
        {
            q.sndq2 = q.sndq;
            q.sndq = MODEL_SYN_OCTET[];
        }
        return q;
    }

    private bool modelSegment(ref TcpSlot s, ulong nowMs, bool probe, out ModelSegment ms)
    {
        // Decline the model for a wrapped child ring behind an
        // unacknowledged SYN. flushSegment then takes its direct ring
        // fallback, which carries the same seq and bytes without the
        // sendq bridge. [Ticket 2fea09befc]
        if (!s.synAcked && s.txCount > 0 && s.txHead + s.txCount > s.txRing.length)
            return false;
        ModelSockState q = makeModelSockState(s, nowMs, probe);
        return modelOutputSegmentForState(q, s.state, ms);
    }

    /// Encode advertised receive window for the TCP header.
    /// SYN and SYN,ACK headers are never scaled (RFC 7323 section 2.2).
    private static ushort advertisedWindow(const ref TcpSlot s, bool isSyn = false) pure @nogc nothrow
    {
        immutable size_t freeBytes = s.rxRing.length > s.rxCount ? s.rxRing.length - s.rxCount : 0;
        if (!isSyn && s.wscaleEnabled)
        {
            immutable size_t scaled = freeBytes >> s.rcvScale;
            return cast(ushort)(scaled > 65535 ? 65535 : scaled);
        }
        return cast(ushort)(freeBytes > 65535 ? 65535 : freeBytes);
    }

    /// Returns the advertised receive window in unscaled byte units.
    private static uint advertisedWindowBytes(const ref TcpSlot s, ushort wireWnd, bool isSyn = false) pure @nogc nothrow
    {
        if (!isSyn && s.wscaleEnabled)
            return scaleWindow(wireWnd, s.rcvScale);
        return wireWnd;
    }

    /// Build and send one segment from slot state. The source is the
    /// slot's bound address; the wildcard resolves to the stack's
    /// configured address. The advertised window is the clamped free
    /// receive ring space.
    private SegSend sendSlotSegment(ref TcpSlot s, ubyte flags, uint seq, uint ack,
            bool withOpts, const(ubyte)[] data, ulong nowMs, ubyte[] txFrameBuf,
            out size_t frameLen, ushort gsoSize = 0)
    {
        immutable bool isSyn = (flags & TCP_SYN) != 0;
        immutable ushort wnd = advertisedWindow(s, isSyn);
        immutable ubyte optWscale = (withOpts && isSyn) ? s.rcvScale : 0;
        // A Fast Open SYN carries either a cookie request or a cached
        // cookie on the client side, or a cookie grant on the server
        // SYN,ACK (tickets 2fea09befc, b11a904f5e).
        bool tfoReq = false;
        const(ubyte)[] tfoCookie = null;
        if (withOpts && isSyn)
        {
            if ((flags & TCP_ACK) != 0 && s.tfoGrantCookie)
                tfoCookie = s.tfoGrantValue[];
            else if ((flags & TCP_ACK) == 0 && s.tfoClientActive)
            {
                if (s.tfoClientRequest)
                    tfoReq = true;
                else if (s.tfoClientCookieLen >= 4 && s.tfoClientCookieLen <= 16
                        && (s.tfoClientCookieLen & 1) == 0)
                    tfoCookie = s.tfoClientCookie[0 .. s.tfoClientCookieLen];
            }
        }
        SegSend res;
        if (s.peerIsIpv6)
        {
            if (stack6_ is null)
            {
                frameLen = 0;
                return SegSend.failed;
            }
            ubyte[16] srcIp6 = s.localIp6;
            if (isZeroIp6(srcIp6))
                srcIp6 = stack6_.config.localIp;
            res = buildTcpSegmentV6(srcIp6, s.peerIp6, s.localPort, s.peerPort,
                    seq, ack, flags, wnd, withOpts, data, nowMs, txFrameBuf,
                    frameLen, optWscale, tfoCookie, tfoReq);
        }
        else
        {
            ubyte[4] srcIp = s.localIp;
            if (isWildcardIp(srcIp))
                srcIp = stack_.config.localIp;
            res = buildTcpSegment(srcIp, s.peerIp, s.localPort, s.peerPort,
                    seq, ack, flags, wnd, withOpts, data, gsoSize, nowMs, txFrameBuf,
                    frameLen, &tslots[slotIndexOf(s)], optWscale, tfoCookie, tfoReq); // the cache lives in the table slot
        }
        // Ticket c2c1669fc1: commit-after-accept. With a shard sink
        // installed the table owns frame delivery: hand the built
        // frame to the sink before any state discharges. A busy sink
        // (driver ring full under delayed TX completion) reports 0,
        // and the frame is neither staged nor held: report sinkBusy
        // with an empty buffer so the caller keeps snd_nxt, the
        // delayed-ACK state, and the ring exactly where they were.
        // The bytes then re-enter the flush path on the busy-retry
        // clock, so a refused frame cannot wait for the 1 s RTO and
        // cannot go out twice.
        if (res == SegSend.sent && emitSink !is null)
        {
            immutable int accepted = callEmitSink(emitSink, cast(void*)&this,
                    txFrameBuf[0 .. frameLen]);
            if (accepted <= 0)
            {
                frameLen = 0;
                return SegSend.sinkBusy;
            }
            // The sink took ownership: the frame is staged or held.
            // Report an empty buffer so no caller re-pushes it.
            frameLen = 0;
        }
        // Every emitted frame carries the current rcv_nxt in its ack
        // field: a sent frame discharges any delayed ACK (ticket
        // 85f7fd8cdb).
        if (res == SegSend.sent)
        {
            s.sinkBusyActive = false;
            s.sinkBusySinceMs = 0;
            immutable bool sync = s.rxWindowDirty || s.pendingAck;
            s.lastRxWindow = advertisedWindowBytes(s, wnd, isSyn);
            s.rxWindowDirty = false;
            if (s.pendingAck)
            {
                s.pendingAck = false;
                s.delackSegs = 0;
                s.tt_delack.clear();
            }
            if (sync)
                syncTimerBit(slotIndexOf(s));
        }
        return res;
    }

    private int slotIndexOf(ref TcpSlot s) @trusted
    {
        return cast(int)(&s - tslots.ptr);
    }

    /// Build one TCP segment (base header, optional MSS option), write
    /// the RFC 793 pseudo-header checksum, and hand it to
    /// Ipv4Stack.sendPacket. gsoSize above zero marks a GSO frame:
    /// data may then span several segments, the checksum field holds
    /// the first segment's seed, and the IPv4 layer lets the frame
    /// past the PMTU test. [Ticket 81e97e63fb]
    private SegSend buildTcpSegment(const(ubyte)[4] srcIp, const(ubyte)[4] dstIp,
            ushort sp, ushort dp, uint seq, uint ack, ubyte flags, ushort wnd,
            bool withOpts, const(ubyte)[] data, ushort gsoSize, ulong nowMs, ubyte[] txFrameBuf,
            out size_t frameLen, TcpSlot* macCache = null, ubyte optWscale = 0,
            const(ubyte)[] tfoCookie = null, bool tfoRequest = false)
    {
        frameLen = 0;
        immutable size_t dataCap = gsoSize != 0 ? POSIX_TCP_MSS * POSIX_TCP_GSO_MAX_SEGS
            : POSIX_TCP_MSS;
        if (data.length > dataCap)
            return SegSend.failed;
        immutable bool withTfoCookie = tfoCookie.length >= 4 && tfoCookie.length <= 16
            && (tfoCookie.length & 1) == 0;
        immutable bool withTfoReq = !withTfoCookie && tfoRequest;
        immutable size_t tfoOptBytes = withTfoCookie ? (((2 + tfoCookie.length) + 3) / 4) * 4
            : (withTfoReq ? 4 : 0);
        immutable size_t optBytes = withOpts ? (optWscale > 0 ? 8 : 4) + tfoOptBytes : 0;
        immutable size_t hlen = TCP_HLEN_MIN + optBytes;
        // 28 octets covers MSS(4) + WS(4) + padded 16-octet kind-34 cookie(20).
        ubyte[TCP_HLEN_MIN + 28 + POSIX_TCP_MSS * POSIX_TCP_GSO_MAX_SEGS] seg;

        TcpHeader th;
        th.srcPort(sp);
        th.dstPort(dp);
        th.seqNum(seq);
        th.ackNum(ack);
        th.setDataOffset(cast(ubyte)(hlen / 4));
        th.flags = flags;
        th.window(wnd);
        th.checksum(0);
        th.urgentPtr(0);
        auto hs = MutPacketSlice(seg[0 .. TCP_HLEN_MIN]);
        if (!writeTcpHeader(hs, th))
            return SegSend.failed;

        size_t len = TCP_HLEN_MIN;
        if (withOpts)
        {
            seg[len + 0] = 2; // MSS option
            seg[len + 1] = 4;
            seg[len + 2] = cast(ubyte)(POSIX_TCP_MSS >> 8);
            seg[len + 3] = cast(ubyte)(POSIX_TCP_MSS & 0xFF);
            len += 4;
            if (optWscale > 0)
            {
                seg[len + 0] = 1; // NOP pad
                seg[len + 1] = 3; // RFC 7323 window scale
                seg[len + 2] = 3;
                seg[len + 3] = optWscale > 14 ? 14 : optWscale;
                len += 4;
            }
            if (withTfoReq)
            {
                seg[len + 0] = 1; // NOP pad
                seg[len + 1] = 1; // NOP pad
                seg[len + 2] = 34; // RFC 7413 4.1.1 cookie request
                seg[len + 3] = 2; // Length: 2 (empty)
                len += 4;
            }
            else if (withTfoCookie)
            {
                immutable size_t optLen = 2 + tfoCookie.length;
                immutable size_t padTotal = ((optLen + 3) / 4) * 4;
                if (padTotal - optLen == 2)
                {
                    seg[len + 0] = 1; // NOP align before kind 34
                    seg[len + 1] = 34;
                    seg[len + 2] = cast(ubyte) optLen;
                    seg[len + 3 .. len + 3 + tfoCookie.length] = tfoCookie[];
                    seg[len + 3 + tfoCookie.length] = 1; // NOP pad to 32-bit boundary
                }
                else
                {
                    seg[len + 0] = 34;
                    seg[len + 1] = cast(ubyte) optLen;
                    seg[len + 2 .. len + 2 + tfoCookie.length] = tfoCookie[];
                }
                len += padTotal;
            }
        }
        seg[len .. len + data.length] = data[];
        len += data.length;

        // Ticket f68a61f8b4: with negotiated TX offload the frame
        // carries the pseudo-header seed with the length term, and
        // the device completes the checksum from it on submit. EC2
        // wire capture proved the device does not add the length
        // word. Without the negotiated flag the full software
        // checksum stays.
        immutable bool useSeed = stack_.config.txChecksumOffload;
        if (useSeed)
        {
            // On a GSO frame the seed covers only the first segment:
            // the device rebuilds every cut segment's checksum from
            // its own pseudo-header and rewrites this field. The first
            // segment's seed stays in the field as the wire convention
            // the gate run inspects. [Ticket 81e97e63fb]
            immutable ushort seedLen = gsoSize != 0 ? toExact!ushort(addExact(hlen,
                    data.length < gsoSize ? data.length : gsoSize)) : toExact!ushort(len);
            writeU16BE(seg[16 .. 18], partialChecksumSeed(srcIp, dstIp, IPPROTO_TCP, seedLen));
        }
        else
            writeU16BE(seg[16 .. 18], tcpChecksum(srcIp, dstIp, seg[0 .. len]));

        // Ticket 7aaa4d588c: with a slot hint, submit through the cached
        // next-hop MAC while the ARP epoch and entry expiry still
        // prove it. Without a hint or proof, the full resolution
        // path runs, exactly as before.
        bool sent = false;
        if (macCache !is null)
        {
            immutable uint gen = stack_.arp.generation();
            if (macCache.txMacKnown && macCache.txMacEpoch == gen
                    && macCache.txMacIp == dstIp && nowMs < macCache.txMacUntilMs)
                sent = stack_.sendFrameToMac(macCache.txMac, dstIp, IPPROTO_TCP,
                        seg[0 .. len], nowMs, txFrameBuf, frameLen, gsoSize != 0);
            if (!sent)
            {
                ubyte[6] mac;
                ulong untilMs;
                if (stack_.nextHopMac(dstIp, nowMs, mac, untilMs))
                {
                    if (!stack_.sendFrameToMac(mac, dstIp, IPPROTO_TCP,
                            seg[0 .. len], nowMs, txFrameBuf, frameLen, gsoSize != 0))
                        return SegSend.failed;
                    macCache.txMac = mac;
                    macCache.txMacIp = dstIp;
                    macCache.txMacEpoch = gen;
                    macCache.txMacUntilMs = untilMs;
                    macCache.txMacKnown = true;
                    sent = true;
                }
            }
        }
        if (!sent)
        {
            bool arpPending;
            if (!stack_.sendPacket(dstIp, IPPROTO_TCP, seg[0 .. len], nowMs,
                    txFrameBuf, frameLen, arpPending, gsoSize != 0))
                return arpPending ? SegSend.arpPending : SegSend.failed;
        }
        if (useSeed)
            txSeedPending = true;
        // Ticket 81e97e63fb: a GSO frame carries its segment-size mark
        // together with the seed mark; staging code consumes both.
        if (gsoSize != 0)
        {
            txGsoPending = true;
            txGsoSize = gsoSize;
        }
        return SegSend.sent;
    }

    /// Build one TCP-over-IPv6 segment, write the RFC 8200 pseudo-header
    /// checksum, and hand it to Ipv6Stack.sendPacket.
    private SegSend buildTcpSegmentV6(const ref ubyte[16] srcIp6,
            const ref ubyte[16] dstIp6, ushort sp, ushort dp, uint seq, uint ack,
            ubyte flags, ushort wnd, bool withOpts, const(ubyte)[] data, ulong nowMs,
            ubyte[] txFrameBuf, out size_t frameLen, ubyte optWscale = 0,
            const(ubyte)[] tfoCookie = null, bool tfoRequest = false)
    {
        frameLen = 0;
        if (stack6_ is null || data.length > POSIX_TCP6_MSS)
            return SegSend.failed;
        immutable bool withTfoCookie = tfoCookie.length >= 4 && tfoCookie.length <= 16
            && (tfoCookie.length & 1) == 0;
        immutable bool withTfoReq = !withTfoCookie && tfoRequest;
        immutable size_t tfoOptBytes = withTfoCookie ? (((2 + tfoCookie.length) + 3) / 4) * 4
            : (withTfoReq ? 4 : 0);
        immutable size_t optBytes = withOpts ? (optWscale > 0 ? 8 : 4) + tfoOptBytes : 0;
        immutable size_t hlen = TCP_HLEN_MIN + optBytes;
        ubyte[TCP_HLEN_MIN + 28 + POSIX_TCP6_MSS] seg;

        TcpHeader th;
        th.srcPort(sp);
        th.dstPort(dp);
        th.seqNum(seq);
        th.ackNum(ack);
        th.setDataOffset(cast(ubyte)(hlen / 4));
        th.flags = flags;
        th.window(wnd);
        th.checksum(0);
        th.urgentPtr(0);
        auto hs = MutPacketSlice(seg[0 .. TCP_HLEN_MIN]);
        if (!writeTcpHeader(hs, th))
            return SegSend.failed;

        size_t len = TCP_HLEN_MIN;
        if (withOpts)
        {
            seg[len + 0] = 2; // MSS option
            seg[len + 1] = 4;
            seg[len + 2] = cast(ubyte)(POSIX_TCP6_MSS >> 8);
            seg[len + 3] = cast(ubyte)(POSIX_TCP6_MSS & 0xFF);
            len += 4;
            if (optWscale > 0)
            {
                seg[len + 0] = 1; // NOP pad
                seg[len + 1] = 3; // RFC 7323 window scale
                seg[len + 2] = 3;
                seg[len + 3] = optWscale > 14 ? 14 : optWscale;
                len += 4;
            }
            if (withTfoReq)
            {
                seg[len + 0] = 1; // NOP pad
                seg[len + 1] = 1; // NOP pad
                seg[len + 2] = 34; // RFC 7413 4.1.1 cookie request
                seg[len + 3] = 2; // Length: 2 (empty)
                len += 4;
            }
            else if (withTfoCookie)
            {
                immutable size_t optLen = 2 + tfoCookie.length;
                immutable size_t padTotal = ((optLen + 3) / 4) * 4;
                if (padTotal - optLen == 2)
                {
                    seg[len + 0] = 1; // NOP align before kind 34
                    seg[len + 1] = 34;
                    seg[len + 2] = cast(ubyte) optLen;
                    seg[len + 3 .. len + 3 + tfoCookie.length] = tfoCookie[];
                    seg[len + 3 + tfoCookie.length] = 1; // NOP pad to 32-bit boundary
                }
                else
                {
                    seg[len + 0] = 34;
                    seg[len + 1] = cast(ubyte) optLen;
                    seg[len + 2 .. len + 2 + tfoCookie.length] = tfoCookie[];
                }
                len += padTotal;
            }
        }
        seg[len .. len + data.length] = data[];
        len += data.length;

        writeU16BE(seg[16 .. 18], tcpv6Checksum(srcIp6, dstIp6, seg[0 .. len]));

        bool ndpPending;
        if (!stack6_.sendPacket(dstIp6, IPPROTO_TCP, seg[0 .. len], nowMs,
                txFrameBuf, frameLen, ndpPending, false))
            return ndpPending ? SegSend.arpPending : SegSend.failed;
        return SegSend.sent;
    }

    /// Move at most one un-sent run onto the wire, capped by the peer
    /// window and the MSS. With TSO4 negotiated a trivial release goes
    /// out as one GSO frame of up to POSIX_TCP_GSO_MAX_SEGS segments.
    /// Window or ARP exhaustion leaves the bytes queued for the next
    /// call.
    private bool flushSegment(int tidx, ulong nowMs, ubyte[] txFrameBuf,
            out size_t frameLen, out bool sinkBusy)
    {
        frameLen = 0;
        sinkBusy = false;
        TcpSlot* s = &tslots[tidx];
        if (s.txCount == s.txSent)
            return false;
        // Ticket 2b0ac86a6b: a slot with a deferred close flushes the
        // rest of its ring from ESTABLISHED or CLOSE_WAIT; the flush
        // that moves the last bytes carries the FIN.
        immutable bool draining = s.finPending
            && (s.state == TcpState.ESTABLISHED || s.state == TcpState.CLOSE_WAIT);
        immutable bool closeWaitSend = s.closeWaitSend && s.state == TcpState.CLOSE_WAIT;
        if (s.state != TcpState.ESTABLISHED && !draining && !closeWaitSend)
            return false;
        immutable uint inflight = s.sndNxt.raw - s.sndUna.raw - (s.synAcked ? 0 : 1);
        immutable uint effCwnd = ccEnabled() ? (s.sndCwnd > 0 ? s.sndCwnd : 10 * POSIX_TCP_MSS)
            : uint.max;
        immutable uint effWnd = s.sndWnd < effCwnd ? s.sndWnd : effCwnd;
        immutable uint room = effWnd >= inflight ? effWnd - inflight : 0;
        immutable size_t unsent = s.txCount - s.txSent;
        immutable size_t effMss = s.peerIsIpv6 ? POSIX_TCP6_MSS : POSIX_TCP_MSS;
        size_t n = unsent < effMss ? unsent : effMss;
        if (n > room)
            n = room;
        if (n == 0)
            return false;
        // BBR pacing (ticket e8a828d3b3): hold the release until the
        // virtual clock (1 ms per model tick, as in
        // plat.unikraft.clock) reaches the next scheduled tick. The
        // bytes stay queued for the next flush. NewReno and CUBIC
        // report an open schedule, so their releases never wait here.
        immutable bool pacedHold = clockUs > 0 ? !s.cc.pacingAllowsUs(ccAlgo,
                clockUs) : !s.cc.pacingAllows(ccAlgo, nowMs);
        if (pacedHold)
        {
            if (clockUs > 0 && ccAlgo == CongestionAlgo.bbr)
            {
                immutable ulong pUs = s.cc.pacingNextSendUs(ccAlgo);
                if (pUs > clockUs && pUs < nextPacingDeadlineUs)
                    nextPacingDeadlineUs = pUs;
            }
            // Ticket b2f72f1c7e: a pacing hold must not strand the
            // bytes without a clock. Retry on the short TX clock.
            if (!s.tt_rexmt.armed && !s.tt_persist.armed)
            {
                armTxRetry(*s, nowMs);
                syncTimerBit(tidx);
            }
            return false;
        }
        // Model-driven output: tcp_output_really computes this flush's
        // header and payload; the transport below carries whichever
        // segment results (ticket 531cc82d4b).
        // Ticket 7aaa4d588c: the model's answer for a plain queued
        // release is predictable: seq = snd_nxt, ack = rcv_nxt, PSH
        // only when the release drains the un-acked queue's tail, and
        // the length is the same clamp computed above. Under these
        // guards the run skips the model build. A FIN in the queue,
        // an unacknowledged SYN, a closed window, or any other state
        // runs the model, which owns those cases.
        if (n == 0)
            return false; // nothing to flush: the model only ever
        // emits here when it has payload (FIN frames come from the
        // persist, keep, and retransmit outcomes).
        ubyte[POSIX_TCP_MSS * POSIX_TCP_GSO_MAX_SEGS] chunk;
        const(ubyte)[] segData;
        size_t sendLen;
        ubyte sendFlags;
        uint sendSeq, sendAck;
        immutable bool trivial = (s.state == TcpState.ESTABLISHED || draining)
            && n > 0 && !s.finSent && s.synAcked && s.sndWnd > 0;
        // Ticket 81e97e63fb: on a TSO4-negotiated device a trivial
        // release merges up to POSIX_TCP_GSO_MAX_SEGS segments into one
        // GSO frame, still capped by the peer window and the staged
        // payload. Model-owned cases keep one segment per frame, so
        // every conformance trace path is untouched. The device cuts
        // the frame before the wire; sequence accounting below
        // advances by the merged length.
        // Ticket b6e694596f: with an emit sink installed the merge is
        // allowed only when the sink declared GSO acceptance. A sink
        // that cannot carry the mark refused the merged frame (its
        // staging slot ended below one GSO frame), the bridge hold
        // then took a frame that could never leave, and the wire-order
        // hold rule silenced every later frame. A plain-segment release
        // fits every sink stage, so an undeclared sink always makes
        // progress. Without a sink the pump stages the frame itself,
        // mark included, and keeps the merge.
        size_t gsoSize = 0;
        if (trivial && !s.peerIsIpv6 && stack_.config.txSegmentOffload
                && (emitSink is null || emitSinkGso))
        {
            // Ticket 322fc89639: the merged frame must fit the caller's
            // staging buffer. Cap the merge at the buffer minus the
            // Ethernet, IPv4, and TCP headers. The 3072-byte bridge
            // scratch holds a full 2-MSS frame; shorter buffers clamp.
            immutable size_t frameHead = cast(size_t)(ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN);
            immutable size_t headroom = txFrameBuf.length > frameHead
                ? txFrameBuf.length - frameHead : 0;
            immutable size_t fullCap = POSIX_TCP_MSS * POSIX_TCP_GSO_MAX_SEGS;
            immutable size_t gsoCap = headroom < fullCap ? headroom : fullCap;
            size_t g = unsent < gsoCap ? unsent : gsoCap;
            if (g > room)
                g = room;
            // Ticket 2b0ac86a6b: a deferred close must not put the
            // FIN on a GSO frame; the device copies the header to
            // every cut segment, so the flag would repeat. Merging
            // stays allowed while unmerged bytes stay behind.
            if (g > POSIX_TCP_MSS && (!s.finPending || g < unsent))
            {
                n = g;
                gsoSize = POSIX_TCP_MSS;
            }
        }
        if (trivial)
        {
            immutable bool pshNow = s.sndNxt.raw - s.sndUna.raw + n == s.txCount;
            sendLen = n;
            sendFlags = pshNow ? cast(ubyte)(TCP_PSH | TCP_ACK) : TCP_ACK;
            sendSeq = s.sndNxt.raw;
            sendAck = s.rcvNxt.raw;
            immutable size_t pos = (s.txHead + s.txSent) & (s.txRing.length - 1);
            if (n <= s.txRing.length - pos)
                segData = s.txRing[pos .. pos + n];
            else
            {
                ringPeek(s.txRing, pos, n, chunk[0 .. n]);
                segData = chunk[0 .. n];
            }
        }
        else
        {
            ModelSegment ms;
            immutable bool useModel = modelSegment(*s, nowMs, false, ms)
                && ms.dataLen > 0 && ms.dataLen <= n;
            if (useModel)
            {
                // Ticket 7aaa4d588c: hand the model payload to the segment
                // builder directly; the chunk staging copy bought nothing.
                segData = ms.data[0 .. ms.dataLen];
                sendLen = ms.dataLen;
                sendFlags = ms.flags;
                sendSeq = ms.seq;
                sendAck = ms.ack;
            }
            else if (n == 0)
                return false; // nothing to flush
            else
            {
                sendLen = n;
                sendFlags = cast(ubyte)(TCP_PSH | TCP_ACK);
                sendSeq = s.sndNxt.raw;
                sendAck = s.rcvNxt.raw;
                // Ticket 7aaa4d588c: read the run straight off the ring
                // when it does not wrap; only a wrapped run needs the
                // staging copy.
                immutable size_t pos = (s.txHead + s.txSent) & (s.txRing.length - 1);
                if (n <= s.txRing.length - pos)
                    segData = s.txRing[pos .. pos + n];
                else
                {
                    ringPeek(s.txRing, pos, n, chunk[0 .. n]);
                    segData = chunk[0 .. n];
                }
            }
        }
        // Ticket 2b0ac86a6b: this release moves the last queued bytes
        // of a closing slot: carry the FIN on it, consuming one
        // sequence number exactly like the immediate close path.
        immutable bool carryFin = s.finPending && sendLen == unsent;
        if (carryFin)
            sendFlags = cast(ubyte)(sendFlags | TCP_FIN);
        size_t flen;
        immutable SegSend segRes = sendSlotSegment(*s, sendFlags, sendSeq,
                sendAck, false, segData, nowMs, txFrameBuf, flen, cast(ushort) gsoSize);
        if (segRes != SegSend.sent)
        {
            // Ticket b2f72f1c7e: the ARP-pending attempt wrote its
            // request frame into txFrameBuf. Hand it to the caller
            // instead of discarding it. Queue a short retry while the
            // un-started bytes have no other clock.
            frameLen = segRes == SegSend.arpPending ? flen : 0;
            if (segRes == SegSend.sinkBusy)
            {
                // Ticket c2c1669fc1: the shard sink is busy, nothing
                // was committed. Arm the 1 ms busy clock even when a
                // rexmt clock runs, so the retry rides the next pump
                // round instead of waiting for the RTO floor.
                if (sinkBusyTimedOut(*s, nowMs))
                {
                    dropTimedOut(tidx);
                    return false;
                }
                sinkBusy = true;
                armTxBusyRetry(*s, nowMs);
                syncTimerBit(tidx);
            }
            else if (!s.tt_rexmt.armed && !s.tt_persist.armed)
            {
                armTxRetry(*s, nowMs);
                syncTimerBit(tidx);
            }
            return false;
        }
        s.sndNxt = s.sndNxt.add(cast(uint) sendLen);
        s.txSent += sendLen;
        s.txRetryProbes = 0;
        s.lastTxMs = nowMs;
        if (!s.rttSampleActive && sendLen > 0)
        {
            s.rttSampleActive = true;
            s.rttSampleSeq = sendSeq;
            s.rttSampleMs = nowMs;
        }
        if (carryFin)
        {
            // The FIN is on the wire: the slot now runs the normal
            // close exchange. FIN retransmit rides the existing RTO
            // clock armed just below.
            s.finSent = true;
            s.finPending = false;
            s.sndNxt = s.sndNxt.add(1);
            s.state = s.state == TcpState.ESTABLISHED ? TcpState.FIN_WAIT_1 : TcpState.LAST_ACK;
            s.tt_keep.clear();
            s.tt_persist.clear();
            s.persistIntvlMs = 0;
            syncTimerBit(tidx);
        }
        // Book this release in the pacing schedule: the next data
        // flush cannot precede the returned tick (ticket e8a828d3b3).
        // The call is inert for the unpaced window controllers.
        if (clockUs > 0)
        {
            immutable ulong nextUs = s.cc.paceSegmentUs(ccAlgo, cast(uint) sendLen, clockUs);
            if (ccAlgo == CongestionAlgo.bbr && nextUs > clockUs && nextUs < nextPacingDeadlineUs)
                nextPacingDeadlineUs = nextUs;
        }
        else
        {
            s.cc.paceSegment(ccAlgo, cast(uint) sendLen, nowMs);
        }
        // Unacked octets are on the wire: start the RTO clock (the
        // model arms tt_rexmt with start_tt_rexmt_gen on output).
        if (!s.tt_rexmt.armed)
        {
            armShimRexmt(s.tt_rexmt, RexmtMode.Rexmt, 0, nowMs);
            noteDeadline(s.tt_rexmt.deadline);
            syncTimerBit(tidx);
        }
        frameLen = flen;
        return true;
    }

    /// Arm (or re-baseline) the zero-window persist timer.
    private void armPersist(ref TcpSlot s, ulong nowMs) pure @nogc nothrow
    {
        s.persistIntvlMs = POSIX_PERSIST_BASE_MS;
        s.tt_persist.arm(nowMs + s.persistIntvlMs);
        noteDeadline(s.persistIntvlMs + nowMs);
    }

    /// Arm the short TX retry clock. A deferred flush with queued
    /// bytes and no unacked data has no other timer: the RTO clock
    /// only runs after a successful flush. [Ticket b2f72f1c7e]
    private void armTxRetry(ref TcpSlot s, ulong nowMs) pure @nogc nothrow
    {
        s.persistIntvlMs = POSIX_TX_RETRY_MS;
        s.tt_persist.arm(nowMs + POSIX_TX_RETRY_MS);
        noteDeadline(s.tt_persist.deadline);
    }

    /// Returns true after POSIX_TX_BUSY_MAX_MS of unbroken sinkBusy refusals.
    private bool sinkBusyTimedOut(ref TcpSlot s, ulong nowMs) pure @nogc nothrow
    {
        if (!s.sinkBusyActive)
        {
            s.sinkBusyActive = true;
            s.sinkBusySinceMs = nowMs;
            return false;
        }
        if (nowMs >= s.sinkBusySinceMs && (nowMs - s.sinkBusySinceMs) >= POSIX_TX_BUSY_MAX_MS)
        {
            s.sinkBusyActive = false;
            s.sinkBusySinceMs = 0;
            return true;
        }
        return false;
    }

    /// Defers a refused close-time abort RST so sendPendingRst retries it.
    private void deferCloseRst(int tidx, ubyte flags, uint seq, uint ack, SegSend res, ulong nowMs)
    {
        TcpSlot* s = &tslots[tidx];
        s.appClosed = true;
        s.osSockHandle = null;
        s.rstPending = true;
        s.rstTimeoutClose = false;
        s.rstRetries = (res == SegSend.sinkBusy) ? 0 : 1;
        s.rstFlags = flags;
        s.rstSeq = seq;
        s.rstAck = ack;
        s.tt_rexmt.clear();
        s.tt_keep.clear();
        s.tt_delack.clear();
        s.tt_fin_wait_2.clear();
        s.tt_conn_est.clear();
        s.finPending = false;
        s.synBusyRetry = false;
        if (res == SegSend.sinkBusy)
        {
            if (!s.sinkBusyActive)
            {
                s.sinkBusyActive = true;
                s.sinkBusySinceMs = nowMs;
            }
            armTxBusyRetry(*s, nowMs);
        }
        else
        {
            armTxRetry(*s, nowMs);
        }
        syncTimerBit(tidx);
    }

    /// Re-drive a flush the shard sink refused, one clock tick later
    /// (ticket c2c1669fc1). The persist timer carries it, like the
    /// longer TX retry above.
    private void armTxBusyRetry(ref TcpSlot s, ulong nowMs) pure @nogc nothrow
    {
        s.persistIntvlMs = POSIX_TX_BUSY_RETRY_MS;
        s.tt_persist.arm(nowMs + POSIX_TX_BUSY_RETRY_MS);
        noteDeadline(s.tt_persist.deadline);
    }

    /// Send the saved data-after-close reset. Only an accepted frame releases
    /// the slot. A busy sink keeps the pending reset and its 1 ms clock.
    private SegSend sendPendingRst(int idx, ulong nowMs, ubyte[] txFrameBuf, out size_t frameLen)
    {
        TcpSlot* s = &tslots[idx];
        immutable SegSend res = sendSlotSegment(*s, s.rstFlags, s.rstSeq,
                s.rstAck, false, null, nowMs, txFrameBuf, frameLen);
        if (res == SegSend.sent)
        {
            s.rstPending = false;
            s.rstRetries = 0;
            if (s.rstTimeoutClose)
            {
                s.rstTimeoutClose = false;
                dropTimedOut(idx);
            }
            else
                releaseSlot(idx);
            return res;
        }
        // The pending reset owns retry timing. Cancel RTO so an expired
        // RTO cannot bypass the retry deadline.
        s.tt_rexmt.clear();
        if (res == SegSend.sinkBusy)
        {
            if (sinkBusyTimedOut(*s, nowMs))
            {
                s.rstPending = false;
                s.rstRetries = 0;
                if (s.rstTimeoutClose)
                {
                    s.rstTimeoutClose = false;
                    dropTimedOut(idx);
                }
                else
                    releaseSlot(idx);
                return res;
            }
            armTxBusyRetry(*s, nowMs);
        }
        else
        {
            s.rstRetries += 1;
            if (s.rstRetries > POSIX_RST_RETRY_MAX)
            {
                s.rstPending = false;
                s.rstRetries = 0;
                if (s.rstTimeoutClose)
                {
                    s.rstTimeoutClose = false;
                    dropTimedOut(idx);
                }
                else
                    releaseSlot(idx);
                return res;
            }
            armTxRetry(*s, nowMs);
        }
        syncTimerBit(idx);
        return res;
    }

    /// Timer expired with retries exhausted (timer_tt_rexmtsyn_1) or
    /// keep-alive probes unanswered: drop the connection with a
    /// latched timeout. When appClosed is set, free the slot now.
    private void dropTimedOut(int idx)
    {
        TcpSlot* s = &tslots[idx];
        markEvent(FD_TCP_BASE + idx); // the latched error reads as ready
        if (s.appClosed)
        {
            releaseSlot(idx);
            return;
        }
        detachWireConn(idx);
        s.tt_rexmt.clear();
        s.tt_persist.clear();
        s.tt_keep.clear();
        s.tt_delack.clear();
        s.tt_fin_wait_2.clear();
        s.tt_conn_est.clear();
        s.pendingAck = false;
        s.delackSegs = 0;
        s.keepProbes = 0;
        s.persistIntvlMs = 0;
        s.finPumpProbes = 0; // ticket cf59875abd: reset with the slot
        s.txRetryProbes = 0;
        s.finPending = false; // ticket 2b0ac86a6b: the pump dies with the slot
        s.rstPending = false;
        s.rstTimeoutClose = false;
        s.rstRetries = 0;
        s.listenerChildCloseRst = false;
        if (s.state == TcpState.SYN_SENT && s.tfoClientActive && s.tfoClientCookieLen > 0)
        {
            tfoCacheForget(s.peerIsIpv6, s.peerIp, s.peerIp6);
            tfoStats.clientCookieForgotten += 1;
        }
        s.tfoClientActive = false;
        s.tfoClientRequest = false;
        s.tfoClientCookieLen = 0;
        s.tfoSynDataLen = 0;
        s.tfoSynNeverSent = false;
        s.state = TcpState.CLOSED;
        s.softError = SocketError.timeout;
        s.rxCount = 0;
        s.txCount = 0;
        s.txSent = 0;
        clearTimerBit(idx);
    }

    /// Retransmit the oldest outstanding octets once: the SYN while
    /// unacked, else the first in-flight data chunk. The bytes stay
    /// queued (advanceAck owns removal), so the retransmit repeats
    /// the original sequence numbers without moving sndNxt.
    private SegSend rexmitSlot(ref TcpSlot s, ulong nowMs, ubyte[] txFrameBuf, out size_t frameLen)
    {
        frameLen = 0;
        if (!s.synAcked)
        {
            if (s.state == TcpState.SYN_RECEIVED || (s.state == TcpState.ESTABLISHED && s.tfoEarly))
            {
                // Child: the SYN,ACK is outstanding. Repeat it. A Fast
                // Open child sits in ESTABLISHED before the handshake
                // ACK lands (ticket 2fea09befc), so it joins the
                // SYN_RECEIVED repeat here and re-emits the same
                // SYN,ACK, cookie grant included.
                return sendSlotSegment(s, TCP_SYN | TCP_ACK, s.sndNxt.raw - 1,
                        s.rcvNxt.raw, true, null, nowMs, txFrameBuf, frameLen);
            }
            return sendSlotSegment(s, TCP_SYN, s.sndNxt.raw - 1, 0, true, null,
                    nowMs, txFrameBuf, frameLen);
        }
        if (s.txSent > 0 && s.txRing.length > 0)
        {
            immutable size_t effMss = s.peerIsIpv6 ? POSIX_TCP6_MSS : POSIX_TCP_MSS;
            immutable size_t n = s.txSent < effMss ? s.txSent : effMss;
            ubyte[POSIX_TCP_MSS] chunk;
            ringPeek(s.txRing, s.txHead & (s.txRing.length - 1), n, chunk[0 .. n]);
            return sendSlotSegment(s, TCP_PSH | TCP_ACK, s.sndUna.raw,
                    s.rcvNxt.raw, false, chunk[0 .. n], nowMs, txFrameBuf, frameLen);
        }
        // Ticket cf59875abd: the FIN is outstanding. Re-emit it at the
        // number the close path gave it, one below snd_nxt.
        if (s.finSent)
        {
            return sendSlotSegment(s, TCP_FIN | TCP_ACK, s.sndNxt.raw - 1,
                    s.rcvNxt.raw, false, null, nowMs, txFrameBuf, frameLen);
        }
        return SegSend.failed;
    }

    /// Drive one descriptor's timers at nowMs. See tickTimers. txLen is
    /// ref, not out: a slot with no firing must leave the frame written
    /// by an earlier slot untouched (out would zero it on entry).
    private size_t tickSlot(int idx, ulong nowMs, ubyte[] txFrameBuf, ref size_t txLen)
    {
        TcpSlot* s = &tslots[idx];
        if (!s.used || s.state == TcpState.CLOSED)
            return 0;
        if (s.rxWindowDirty)
        {
            s.rxWindowDirty = false;
            immutable ushort wnd = advertisedWindow(*s);
            immutable uint wndBytes = advertisedWindowBytes(*s, wnd);
            immutable bool canReceive = s.state == TcpState.ESTABLISHED
                || s.state == TcpState.FIN_WAIT_1 || s.state == TcpState.FIN_WAIT_2;
            if (canReceive && wndBytes > s.lastRxWindow
                    && (wndBytes - s.lastRxWindow >= POSIX_TCP_MSS || s.rxCount == 0))
            {
                s.pendingAck = true;
                if (!s.tt_delack.armed)
                {
                    s.tt_delack.arm(nowMs + ackPolicy_.delackTimeoutMs);
                    noteDeadline(s.tt_delack.deadline);
                }
            }
            syncTimerBit(idx);
        }
        // A pending reset exclusively owns retry timing. Other timers
        // must not emit while the close RST awaits sink acceptance.
        if (s.rstPending && s.tt_persist.armed)
        {
            if (!s.tt_persist.expires(nowMs))
                return 0;
            sendPendingRst(idx, nowMs, txFrameBuf, txLen);
            return 1;
        }
        RttInf ri = shimRttInf();
        size_t flen;

        // RTO retransmit: run flat CTFE rule timer_tt_rexmtsyn_1 or
        // timer_tt_rexmt_1, then back off through the pinned BSD list.
        // The model owns exhaustion boundaries and state guards. One
        // firing per call (ticket 56c8220c08).
        if (s.tt_rexmt.armed && s.tt_rexmt.expires(nowMs))
        {
            // A pending reset must win over RTO. Otherwise retransmission
            // or exhaustion can discard it before acceptance.
            if (s.rstPending)
            {
                sendPendingRst(idx, nowMs, txFrameBuf, txLen);
                return 1;
            }
            // A Fast Open child sits in ESTABLISHED while its SYN,ACK
            // is unacked (ticket 2fea09befc). No model retransmit rule
            // covers that state pair, so the shim repeats the SYN,ACK
            // itself, backs off through the pinned BSD list, and drops
            // the child at the TCP_MAXRXTSHIFT boundary the model
            // enforces for handshake children.
            if (s.tfoEarly && !s.synAcked && s.state == TcpState.ESTABLISHED)
            {
                immutable SegSend tfoRes = rexmitSlot(*s, nowMs, txFrameBuf, flen);
                if (tfoRes == SegSend.sinkBusy)
                {
                    txLen = 0;
                    if (sinkBusyTimedOut(*s, nowMs))
                    {
                        dropTimedOut(idx);
                        return 1;
                    }
                    s.tt_rexmt.arm(s.tt_rexmt.mode, s.tt_rexmt.shift,
                            nowMs + POSIX_TX_BUSY_RETRY_MS);
                    noteDeadline(s.tt_rexmt.deadline);
                    syncTimerBit(idx);
                    return 1;
                }
                txLen = flen;
                if (s.tt_rexmt.shift >= TCP_MAXRXTSHIFT)
                {
                    dropTimedOut(idx);
                    return 1;
                }
                startRexmtTimer(s.tt_rexmt, ri, RexmtMode.RexmtSyn,
                        cast(ubyte)(s.tt_rexmt.shift + 1), nowMs);
                noteDeadline(s.tt_rexmt.deadline);
                syncTimerBit(idx);
                return 1;
            }
            if (s.state == TcpState.SYN_SENT && s.tfoClientActive)
            {
                if (s.tfoSynNeverSent)
                {
                    // Cold ARP/NDP or sinkBusy prevented the TFO SYN from leaving:
                    // emit the TFO SYN now without falling back yet.
                    const(ubyte)[] early = null;
                    ubyte[POSIX_TCP_MSS] earlyBuf;
                    if (s.tfoSynDataLen > 0 && s.txRing.length > 0 && s.tfoSynDataLen <= earlyBuf.length)
                    {
                        ringPeek(s.txRing, s.txHead & (s.txRing.length - 1), s.tfoSynDataLen,
                                earlyBuf[0 .. s.tfoSynDataLen]);
                        early = earlyBuf[0 .. s.tfoSynDataLen];
                    }
                    immutable SegSend tfoSynRes = sendSlotSegment(*s, TCP_SYN, s.iss, 0, true,
                            early, nowMs, txFrameBuf, flen);
                    if (tfoSynRes == SegSend.sent)
                        s.tfoSynNeverSent = false;
                    if (tfoSynRes == SegSend.sinkBusy)
                    {
                        txLen = 0;
                        if (sinkBusyTimedOut(*s, nowMs))
                        {
                            dropTimedOut(idx);
                            return 1;
                        }
                        s.tt_rexmt.arm(RexmtMode.RexmtSyn, s.tt_rexmt.shift,
                                nowMs + POSIX_TX_BUSY_RETRY_MS);
                        noteDeadline(s.tt_rexmt.deadline);
                        syncTimerBit(idx);
                        return 1;
                    }
                    txLen = flen;
                    startRexmtTimer(s.tt_rexmt, ri, RexmtMode.RexmtSyn,
                            cast(ubyte)(s.tt_rexmt.shift + 1), nowMs);
                    noteDeadline(s.tt_rexmt.deadline);
                    syncTimerBit(idx);
                    return 1;
                }
                // One-shot RTO fallback: forget any cached cookie and downgrade
                // to a plain SYN. Queued early bytes stay in txRing for flush
                // after the handshake completes. [Ticket b11a904f5e]
                if (s.tfoClientCookieLen > 0)
                {
                    tfoCacheForget(s.peerIsIpv6, s.peerIp, s.peerIp6);
                    tfoStats.clientCookieForgotten += 1;
                }
                s.tfoClientActive = false;
                s.tfoClientRequest = false;
                s.tfoClientCookie = s.tfoClientCookie.init;
                s.tfoClientCookieLen = 0;
                s.tfoSynDataLen = 0;
                s.tfoFallbackDone = true;
                s.txSent = 0;
                s.sndNxt = SeqLocal(s.iss + 1);
                tfoStats.clientFallbacks += 1;
            }
            ModelSockState q = makeModelSockState(*s, nowMs, false);
            ModelTimerOutcome outcome;
            const bool evaluated = modelTickRexmt(q, s.state, s.tt_rexmt, outcome);
            if (!evaluated || !outcome.matched)
            {
                // The ordinary rule excludes CLOSE_WAIT, FIN_WAIT_2,
                // TIME_WAIT, and other guarded states. Do not use the
                // BSD fallback to retransmit or re-arm in those states.
                txLen = 0;
                s.tt_rexmt.clear();
                syncTimerBit(idx);
                return 1;
            }
            if (outcome.closeSocket)
            {
                if (outcome.hasSegment)
                {
                    // tcp_drop_and_close emits its RST before the socket
                    // closes. Keep it pending until the sink accepts it.
                    s.rstPending = true;
                    s.rstTimeoutClose = true;
                    s.rstRetries = 0;
                    s.listenerChildCloseRst = false;
                    s.rstFlags = outcome.seg.flags;
                    s.rstSeq = outcome.seg.seq;
                    s.rstAck = outcome.seg.ack;
                    sendPendingRst(idx, nowMs, txFrameBuf, txLen);
                }
                else
                {
                    // SYN_SENT and LISTEN have no close segment.
                    txLen = 0;
                    dropTimedOut(idx);
                }
                return 1;
            }

            SegSend rexRes = SegSend.failed;
            if (outcome.hasSegment && (!s.synAcked || outcome.seg.dataLen > 0
                    || s.txSent == 0) // Ticket cf59875abd: when the outstanding octet is
                // our FIN and the model output does not carry it,
                // rexmitSlot re-emits the FIN below.
                 && !(s.finSent && s.sndUna != s.sndNxt
                    && outcome.seg.dataLen == 0 && (outcome.seg.flags & TCP_FIN) == 0))
            {
                rexRes = sendSlotSegment(*s, outcome.seg.flags, outcome.seg.seq,
                        outcome.seg.ack, outcome.hasMss,
                        outcome.seg.data[0 .. outcome.seg.dataLen], nowMs, txFrameBuf, flen);
            }
            else
            {
                rexRes = rexmitSlot(*s, nowMs, txFrameBuf, flen);
            }
            if (rexRes == SegSend.sinkBusy)
            {
                txLen = 0;
                if (sinkBusyTimedOut(*s, nowMs))
                {
                    dropTimedOut(idx);
                    return 1;
                }
                s.tt_rexmt.arm(s.tt_rexmt.mode, s.tt_rexmt.shift, nowMs + POSIX_TX_BUSY_RETRY_MS);
                noteDeadline(s.tt_rexmt.deadline);
                syncTimerBit(idx);
                return 1;
            }
            if (!s.synAcked && s.synBusyRetry)
            {
                s.synBusyRetry = false;
                if (!s.finPending && !s.rstPending && s.txCount == s.txSent)
                {
                    s.tt_persist.clear();
                    s.persistIntvlMs = 0;
                }
            }
            if (ccEnabled() && s.txSent > 0)
            {
                immutable size_t effMss = s.peerIsIpv6 ? POSIX_TCP6_MSS : POSIX_TCP_MSS;
                immutable uint inf = s.sndNxt.raw >= s.sndUna.raw ? (s.sndNxt.raw - s.sndUna.raw)
                    : 0;
                applyCcTimeout(*s, inf, nowMs, effMss);
            }
            txLen = flen;
            immutable RexmtMode nextMode = s.state == TcpState.SYN_SENT
                ? RexmtMode.RexmtSyn : RexmtMode.Rexmt;
            startRexmtTimer(s.tt_rexmt, ri, nextMode, cast(ubyte)(s.tt_rexmt.shift + 1), nowMs);
            noteDeadline(s.tt_rexmt.deadline);
            syncTimerBit(idx);
            return 1;
        }

        // Zero-window persist: probe while the peer window stays
        // closed; an open window stops the timer and flushes.
        if (s.tt_persist.armed && s.tt_persist.expires(nowMs))
        {
            // A refused data-after-close reset owns this timer until the
            // sink accepts it. Do not enter the ordinary flush or probe path.
            if (s.rstPending)
            {
                sendPendingRst(idx, nowMs, txFrameBuf, txLen);
                return 1;
            }
            if (s.synBusyRetry)
            {
                if (!s.synAcked && (s.state == TcpState.SYN_RECEIVED || s.state == TcpState
                        .SYN_SENT))
                {
                    size_t synFlen;
                    immutable SegSend synRes = s.state == TcpState.SYN_RECEIVED
                        ? sendSlotSegment(*s, TCP_SYN | TCP_ACK, s.sndNxt.raw - 1,
                                s.rcvNxt.raw, true, null, nowMs, txFrameBuf, synFlen) : sendSlotSegment(*s, TCP_SYN,
                                s.sndNxt.raw - 1, 0, true, null, nowMs, txFrameBuf, synFlen);
                    txLen = synFlen;
                    if (synRes == SegSend.sinkBusy)
                    {
                        if (sinkBusyTimedOut(*s, nowMs))
                        {
                            txLen = 0;
                            dropTimedOut(idx);
                            return 1;
                        }
                        armTxBusyRetry(*s, nowMs);
                    }
                    else
                    {
                        s.synBusyRetry = false;
                        s.tt_persist.clear();
                        s.persistIntvlMs = 0;
                    }
                }
                else
                {
                    s.synBusyRetry = false;
                    s.tt_persist.clear();
                    s.persistIntvlMs = 0;
                }
                syncTimerBit(idx);
                return 1;
            }
            if (s.sndWnd > 0)
            {
                size_t busyFlen;
                bool busy;
                immutable bool flushed = flushSegment(idx, nowMs, txFrameBuf, busyFlen, busy);
                txLen = busyFlen;
                if (!s.used || s.state == TcpState.CLOSED)
                {
                    txLen = 0;
                    return 1;
                }
                if (flushed)
                    s.finPumpProbes = 0;
                if (busy)
                {
                    // Ticket c2c1669fc1: the shard sink refused the
                    // frame and flushSegment re-armed the 1 ms busy
                    // clock. A busy pump spends no FIN probe budget:
                    // the peer never saw the bytes, so saturation
                    // cannot starve a closing slot through the cap.
                }
                else if (s.finPending && s.txCount > s.txSent)
                {
                    // Ticket 2b0ac86a6b / a7a4d73b85: a deferred close keeps
                    // the timer as a pump while the ring still holds bytes,
                    // bounded by POSIX_FIN_PUMP_PROBES_MAX when flushes keep
                    // failing with no rexmt timer running.
                    if (!flushed && !s.tt_rexmt.armed)
                    {
                        s.finPumpProbes += 1;
                        if (s.finPumpProbes > POSIX_FIN_PUMP_PROBES_MAX)
                        {
                            dropTimedOut(idx);
                            return 1;
                        }
                    }
                    s.persistIntvlMs = POSIX_FIN_PUMP_MS;
                    s.tt_persist.arm(nowMs + POSIX_FIN_PUMP_MS);
                    noteDeadline(nowMs + POSIX_FIN_PUMP_MS);
                }
                else if (!flushed && s.txCount > s.txSent && !s.tt_rexmt.armed)
                {
                    // Ticket b2f72f1c7e: the retry deferred again, for
                    // example the ARP entry is still pending. Stop after
                    // POSIX_FIN_PUMP_PROBES_MAX so dead peers cannot spin.
                    s.txRetryProbes += 1;
                    if (s.txRetryProbes > POSIX_FIN_PUMP_PROBES_MAX)
                    {
                        dropTimedOut(idx);
                        return 1;
                    }
                    armTxRetry(*s, nowMs);
                }
                else
                {
                    s.tt_persist.clear();
                    s.persistIntvlMs = 0;
                }
                syncTimerBit(idx);
                return 1;
            }
            size_t plen;
            // Ticket cf59875abd: a deferred close under a closed window
            // has a probe budget. Past the cap the connection dies with
            // a latched timeout instead of pumping forever.
            if (s.finPending)
            {
                s.finPumpProbes += 1;
                if (s.finPumpProbes > POSIX_FIN_PUMP_PROBES_MAX)
                {
                    dropTimedOut(idx);
                    return 1;
                }
            }
            ModelSockState pq = makeModelSockState(*s, nowMs, false);
            ModelTimerOutcome pOutcome;
            if (modelTickPersist(pq, s.tt_persist.deadline, true, pOutcome)
                    && pOutcome.matched && pOutcome.hasSegment
                    && pOutcome.seg.flags != 0 && pOutcome.seg.dataLen == 0)
                sendSlotSegment(*s, pOutcome.seg.flags, pOutcome.seg.seq,
                        pOutcome.seg.ack, false, null, nowMs, txFrameBuf, plen);
            else
                sendSlotSegment(*s, TCP_ACK, s.sndNxt.raw, s.rcvNxt.raw,
                        false, null, nowMs, txFrameBuf, plen);
            txLen = plen;
            // Ticket 2b0ac86a6b: a deferred close probes at the fixed pump
            // interval; BSD doubling applies to plain persist timers.
            immutable ulong next = s.finPending ? POSIX_FIN_PUMP_MS
                : (s.persistIntvlMs * 2 > POSIX_PERSIST_MAX_MS
                        ? POSIX_PERSIST_MAX_MS : s.persistIntvlMs * 2);
            s.persistIntvlMs = next;
            s.tt_persist.arm(nowMs + s.persistIntvlMs);
            noteDeadline(nowMs + s.persistIntvlMs);
            syncTimerBit(idx);
            return 1;
        }

        // Delayed ACK deadline (ticket 85f7fd8cdb): the application
        // stayed silent past the deadline. Emit the held ACK now.
        // The model dispatches delayed ACK before keep-alive.
        if (s.tt_delack.armed && s.tt_delack.expires(nowMs))
        {
            immutable bool canReceive = s.state == TcpState.ESTABLISHED
                || s.state == TcpState.FIN_WAIT_1 || s.state == TcpState.FIN_WAIT_2;
            if (s.pendingAck && canReceive)
            {
                immutable SegSend res = sendSlotSegment(*s, TCP_ACK, s.sndNxt.raw,
                        s.rcvNxt.raw, false, null, nowMs, txFrameBuf, flen);
                if (res != SegSend.sent)
                {
                    s.tt_delack.arm(nowMs + ackPolicy_.delackTimeoutMs);
                    noteDeadline(s.tt_delack.deadline);
                }
            }
            else
            {
                s.pendingAck = false;
                s.delackSegs = 0;
                s.tt_delack.clear();
            }
            txLen = flen;
            syncTimerBit(idx);
            return 1;
        }

        // Keep-alive: probe an idle ESTABLISHED descriptor; a reply
        // from the peer (any matched segment) resets the probe count.
        if (s.tt_keep.armed && s.tt_keep.expires(nowMs))
        {
            if (s.state != TcpState.ESTABLISHED)
            {
                s.tt_keep.clear();
                syncTimerBit(idx);
                return 1;
            }
            if (s.tt_rexmt.armed || s.tt_persist.armed || s.txCount != s.txSent)
            {
                // Not idle: defer the probe one interval.
                s.tt_keep.arm(nowMs + POSIX_KEEP_INTVL_MS);
                noteDeadline(nowMs + POSIX_KEEP_INTVL_MS);
                syncTimerBit(idx);
                return 1;
            }
            s.keepProbes += 1;
            if (s.keepProbes > POSIX_KEEP_PROBES_MAX)
            {
                dropTimedOut(idx);
                return 1;
            }
            ModelSockState kq = makeModelSockState(*s, nowMs, true);
            ModelTimerOutcome kOutcome;
            modelTickKeep(kq, s.tt_keep.deadline, kOutcome);
            size_t klen;
            ModelSegment kms;
            if (modelSegment(*s, nowMs, true, kms) && kms.flags != 0 && kms.dataLen == 0)
                sendSlotSegment(*s, kms.flags, kms.seq, kms.ack, false, null,
                        nowMs, txFrameBuf, klen);
            else
                sendSlotSegment(*s, TCP_ACK, s.sndNxt.raw, s.rcvNxt.raw,
                        false, null, nowMs, txFrameBuf, klen);
            txLen = klen;
            s.tt_keep.arm(nowMs + POSIX_KEEP_INTVL_MS);
            noteDeadline(nowMs + POSIX_KEEP_INTVL_MS);
            syncTimerBit(idx);
            return 1;
        }

        // Connection establishment follows keep-alive in the model order.
        // timer_tt_conn_est_1 closes an active connect with ETIMEDOUT.
        // SYN_SENT emits no RST or other segment.
        if (s.tt_conn_est.armed && s.tt_conn_est.expires(nowMs))
        {
            if (s.state == TcpState.SYN_SENT)
            {
                txLen = 0;
                dropTimedOut(idx);
                return 1;
            }
            s.tt_conn_est.clear();
            syncTimerBit(idx);
            return 1;
        }

        // FIN_WAIT_2 max-idle expiry: tcp_close releases the slot and rings.
        if (s.tt_fin_wait_2.armed && s.tt_fin_wait_2.expires(nowMs))
        {
            if (s.state == TcpState.FIN_WAIT_2)
            {
                if (s.appClosed)
                {
                    releaseSlot(idx);
                }
                else
                {
                    detachWireConn(idx);
                    s.state = TcpState.CLOSED;
                    s.eofSeen = true;
                    clearSlotTimers(idx);
                    markEvent(FD_TCP_BASE + idx);
                }
                return 1;
            }
            s.tt_fin_wait_2.clear();
            syncTimerBit(idx);
            return 1;
        }
        return 0;
    }

    /// Apply one acknowledgement: advance sndUna, drop acknowledged
    /// bytes from the transmit ring, restart the RTO clock on new
    /// unacked octets (RFC 6298: a new ack re-arms the timer at the
    /// current shift; a full ack stops it), and promote a fully
    /// acknowledged SYN-RECEIVED socket to ESTABLISHED (RFC 793
    /// Section 3.3).
    private void advanceAck(ref TcpSlot s, uint ackRaw, ulong nowMs)
    {
        immutable SeqLocal ack = SeqLocal(ackRaw);
        if (!ack.gt(s.sndUna) || ack.gt(s.sndNxt))
            return;
        immutable uint delta = ackRaw - s.sndUna.raw;
        uint ackedData = delta;
        if (!s.synAcked)
        {
            ackedData = delta - 1; // the SYN octet occupies one number
            s.synAcked = true;
            s.synBusyRetry = false;
            if (s.tt_persist.armed && s.txCount == s.txSent && !s.finPending && !s.rstPending)
            {
                s.tt_persist.clear();
                s.persistIntvlMs = 0;
            }
        }
        if (ackedData > s.txSent)
            ackedData = cast(uint) s.txSent;
        if (s.txRing.length > 0)
            s.txHead = (s.txHead + ackedData) & (s.txRing.length - 1);
        s.txCount = subExact(s.txCount, cast(size_t) ackedData);
        s.txSent = subExact(s.txSent, cast(size_t) ackedData);
        s.sndUna = ack;
        if (s.sndUna == s.sndNxt)
            s.tt_rexmt.clear();
        else if (s.tt_rexmt.armed)
        {
            armShimRexmt(s.tt_rexmt, s.tt_rexmt.mode, s.tt_rexmt.shift, nowMs);
            noteDeadline(s.tt_rexmt.deadline);
        }
        if (s.synAcked && s.state == TcpState.SYN_RECEIVED)
            s.state = TcpState.ESTABLISHED;
    }

    private static bool isWildcardIp(const ref ubyte[4] ip) pure @nogc nothrow
    {
        return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0;
    }

    private int tcpMatchSlot(const ref ubyte[4] peerIp, ushort peerPort,
            const ref ubyte[4] localIp, ushort localPort) const
    {
        int idx;
        if (tcpConnMap.lookup(connKey(localIp, localPort, peerIp, peerPort), idx))
            return idx;
        static immutable ubyte[4] anyIp = [0, 0, 0, 0];
        if (tcpConnMap.lookup(connKey(anyIp, localPort, peerIp, peerPort), idx))
            return idx;
        return -1;
    }

    private int tcpMatchListener(const ref ubyte[4] localIp, ushort localPort) const
    {
        int idx;
        if (tcpListenMap.lookup(listenKey(localIp, localPort), idx)
                && !(tslots[idx].isIpv6 && tslots[idx].v6Only))
            return idx;
        static immutable ubyte[4] anyIp = [0, 0, 0, 0];
        if (tcpListenMap.lookup(listenKey(anyIp, localPort), idx)
                && !(tslots[idx].isIpv6 && tslots[idx].v6Only))
            return idx;
        return -1;
    }

    private int tcpMatchSlotV6(const ref ubyte[16] peerIp6, ushort peerPort,
            const ref ubyte[16] localIp6, ushort localPort) const
    {
        int idx;
        if (tcpConnMap.lookup(connKey6(localIp6, localPort, peerIp6, peerPort), idx))
            return idx;
        static immutable ubyte[16] anyIp6;
        if (tcpConnMap.lookup(connKey6(anyIp6, localPort, peerIp6, peerPort), idx))
            return idx;
        return -1;
    }

    private int tcpMatchListenerV6(const ref ubyte[16] localIp6, ushort localPort) const
    {
        int idx;
        if (tcpListenMap.lookup(listenKey6(localIp6, localPort), idx))
            return idx;
        static immutable ubyte[16] anyIp6;
        if (tcpListenMap.lookup(listenKey6(anyIp6, localPort), idx))
            return idx;
        return -1;
    }

    private void twLinkTail(int idx)
    {
        twPrev[idx] = twTail;
        twNext[idx] = -1;
        if (twTail >= 0)
            twNext[twTail] = idx;
        else
            twHead = idx;
        twTail = idx;
    }

    private void twUnlink(int idx)
    {
        immutable int prev = twPrev[idx];
        immutable int next = twNext[idx];
        if (prev >= 0)
            twNext[prev] = next;
        else
            twHead = next;
        if (next >= 0)
            twPrev[next] = prev;
        else
            twTail = prev;
        twPrev[idx] = -1;
        twNext[idx] = -1;
    }

    private void twRemove(int idx)
    {
        if (idx < 0 || idx >= MAX_TIME_WAIT || !timeWaits[idx].active)
            return;
        TimeWaitEntry* tw = &timeWaits[idx];
        if (tw.isIpv6)
            twMap.remove(connKey6(tw.localIp6, tw.localPort, tw.peerIp6, tw.peerPort));
        else
            twMap.remove(connKey(tw.localIp, tw.localPort, tw.peerIp, tw.peerPort));
        remPortRef(tw.localPort);
        twUnlink(idx);
        *tw = TimeWaitEntry.init;
        twFree.release(idx);
        if (twActiveCount > 0)
            twActiveCount -= 1;
    }

    /// Record one connection in the 2MSL TIME_WAIT table and release the
    /// TcpSlot and its rings when appClosed is true. Recycles the oldest
    /// entry if the table is full.
    private void enterTimeWait(int tidx, ulong nowMs)
    {
        TcpSlot* s = &tslots[tidx];
        if (s.hasPeer)
        {
            sweepTimeWait(nowMs);
            ubyte[4] lip;
            ubyte[16] lip6;
            FlowTuple twKey;
            if (s.peerIsIpv6)
            {
                lip6 = (stack6_ !is null && isZeroIp6(s.localIp6)) ? stack6_.config.localIp
                    : s.localIp6;
                twKey = connKey6(lip6, s.localPort, s.peerIp6, s.peerPort);
            }
            else
            {
                lip = (stack_ !is null && isWildcardIp(s.localIp)) ? stack_.config.localIp
                    : s.localIp;
                twKey = connKey(lip, s.localPort, s.peerIp, s.peerPort);
            }
            int existing;
            if (twMap.lookup(twKey, existing))
                twRemove(existing);
            int chosen = twFree.alloc();
            if (chosen < 0 && twHead >= 0)
            {
                twRemove(twHead);
                chosen = twFree.alloc();
            }
            if (chosen >= 0)
            {
                TimeWaitEntry* dst = &timeWaits[chosen];
                *dst = TimeWaitEntry.init;
                dst.active = true;
                dst.isIpv6 = s.peerIsIpv6;
                if (s.peerIsIpv6)
                {
                    dst.localIp6 = lip6;
                    dst.peerIp6 = s.peerIp6;
                }
                else
                {
                    dst.localIp = lip;
                    dst.peerIp = s.peerIp;
                }
                dst.localPort = s.localPort;
                dst.peerPort = s.peerPort;
                dst.sndNxt = s.sndNxt.raw;
                dst.rcvNxt = s.rcvNxt.raw;
                dst.tsRecent = s.tsRecent;
                dst.tsRecentOpen = s.tsRecentOpen;
                dst.tsRecentOpenedAt = s.tsRecentOpenedAt;
                dst.expireMs = nowMs + TCPTV_2MSL_TICKS;
                twMap.insert(twKey, chosen);
                addPortRef(dst.localPort);
                twLinkTail(chosen);
                twActiveCount += 1;
            }
        }
        if (s.appClosed)
        {
            releaseSlot(tidx);
            return;
        }
        detachWireConn(tidx);
        s.state = TcpState.TIME_WAIT;
        clearSlotTimers(tidx);
        markEvent(FD_TCP_BASE + tidx);
    }

    /// Clear every TIME_WAIT entry whose 2MSL timer reached expireMs.
    private void sweepTimeWait(ulong nowMs)
    {
        while (twHead >= 0)
        {
            bool expired = false;
            if (!modelTick2Msl(timeWaits[twHead].expireMs, nowMs, expired) || !expired)
                break;
            twRemove(twHead);
        }
    }

    /// Index of the active TIME_WAIT entry matching the quad, or -1.
    private int timeWaitMatch(const ref ubyte[4] peerIp, ushort peerPort,
            const ref ubyte[4] localIp, ushort localPort) const
    {
        int idx;
        if (twMap.lookup(connKey(localIp, localPort, peerIp, peerPort), idx))
            return idx;
        static immutable ubyte[4] anyIp = [0, 0, 0, 0];
        if (twMap.lookup(connKey(anyIp, localPort, peerIp, peerPort), idx))
            return idx;
        return -1;
    }

    private int timeWaitMatchV6(const ref ubyte[16] peerIp6, ushort peerPort,
            const ref ubyte[16] localIp6, ushort localPort) const
    {
        int idx;
        if (twMap.lookup(connKey6(localIp6, localPort, peerIp6, peerPort), idx))
            return idx;
        static immutable ubyte[16] anyIp6;
        if (twMap.lookup(connKey6(anyIp6, localPort, peerIp6, peerPort), idx))
            return idx;
        return -1;
    }

    private FlatSegmentIn makeFlatSegIn(const ref Ipv4Header ipHdr,
            const ref TcpHeader th, const ref RcvOptions ro, const(ubyte)[] data) const pure @nogc nothrow
    {
        FlatSegmentIn f;
        f.hasSrcIp = true;
        f.srcIp = readU32BE(ipHdr.srcAddr);
        f.hasDstIp = true;
        f.dstIp = readU32BE(ipHdr.dstAddr);
        f.hasSrcPort = true;
        f.srcPort = th.srcPort();
        f.hasDstPort = true;
        f.dstPort = th.dstPort();
        f.seq = th.seqNum();
        f.ack = th.ackNum();
        f.flags = th.flags;
        f.win = th.window();
        f.urp = th.urgentPtr();
        f.hasMss = ro.hasMss;
        f.mss = ro.mss;
        f.hasWs = ro.hasWs;
        f.ws = ro.ws;
        f.hasTs = ro.hasTs;
        f.tsVal = ro.tsval;
        f.tsEcr = ro.tsecr;
        f.data = data;
        return f;
    }

    private FlatSocketState makeFlatSlotState(const ref TcpSlot s, ulong nowMs) const pure @nogc nothrow
    {
        FlatSocketState fs = flatInitSocketState(TargetArch.bsd, 1);
        ubyte[4] lip = s.localIp;
        if (isWildcardIp(lip) && stack_ !is null)
            lip = stack_.config.localIp;
        fs.st = s.state;
        fs.hasLocalIp = !isWildcardIp(lip);
        fs.localIp = readU32BE(lip);
        fs.hasLocalPort = s.localPort != 0;
        fs.localPort = s.localPort;
        fs.hasPeerIp = s.hasPeer;
        fs.peerIp = readU32BE(s.peerIp);
        fs.hasPeerPort = s.hasPeer;
        fs.peerPort = s.peerPort;
        fs.hasFid = !s.appClosed;
        fs.finSent = s.finSent;
        fs.cantsndmore = s.finSent || s.appClosed;
        fs.cantrcvmore = s.eofSeen;
        fs.immediateAck = true;
        fs.pawsWindowTicks = TCPTV_PAWS_MS;
        fs.nowTicks = nowMs;
        fs.lastChallengeAckMs = s.lastChallengeAckMs;

        if (stack_ !is null)
        {
            fs.hasLocalIf = true;
            fs.localIfIp = readU32BE(stack_.config.localIp);
            fs.localNetmask = readU32BE(stack_.config.netmask);
        }

        immutable uint freeBytes = cast(uint)(s.rxRing.length > s.rxCount
                ? s.rxRing.length - s.rxCount : 0);
        immutable size_t rawBufLen = s.rxRing.length > 0 ? s.rxRing.length : effectiveRingBytes();
        fs.rcvBuf = rawBufLen > 65_535 ? 65_535u : cast(uint) rawBufLen;
        fs.rcvqLen = cast(uint) s.rxCount;

        fs.cb.iss = SeqLocal(s.iss);
        fs.cb.snd_una = s.sndUna;
        fs.cb.snd_nxt = s.sndNxt;
        fs.cb.snd_max = s.sndNxt;
        fs.cb.snd_wnd = s.sndWnd;
        fs.cb.rcv_nxt = s.rcvNxt;
        fs.cb.irs = s.rcvNxt;
        fs.cb.rcv_wnd = freeBytes > 65_535u ? 65_535u : freeBytes;
        fs.cb.rcv_adv = s.rcvNxt.add(fs.cb.rcv_wnd);
        fs.cb.last_ack_sent = s.rcvNxt;
        fs.cb.t_maxseg = POSIX_TCP_MSS;
        fs.cb.tt_rexmt = s.tt_rexmt;
        fs.cb.tt_keep = s.tt_keep;
        fs.cb.tt_fin_wait_2 = s.tt_fin_wait_2;
        fs.cb.tt_conn_est = s.tt_conn_est;
        if (s.tsRecentOpen)
        {
            fs.cb.ts_recent.open(s.tsRecent);
            fs.tsRecentAgeStart = s.tsRecentOpenedAt;
        }
        if (s.txRing.length > 0)
        {
            if (s.txHead + s.txCount <= s.txRing.length)
                fs.sndq = s.txRing[s.txHead .. s.txHead + s.txCount];
            else
            {
                fs.sndq = s.txRing[s.txHead .. $];
                fs.sndq2 = s.txRing[0 .. s.txHead + s.txCount - s.txRing.length];
            }
        }
        return fs;
    }

    /// RFC 793 3.9 window rule, mirroring flatUpdateSendWindow in
    /// flat.d and the di3_datastuff order the model applies: a
    /// SYN-RECEIVED slot takes every advertised window while no FIN
    /// is in the segment; otherwise the segment must carry new
    /// reliable progress past the sndWl1/sndWl2 image. Ticket
    /// deffa899f5 replaced the old "full ack only" gate, which
    /// dropped window updates riding partial acknowledgements.
    private static bool windowMayAdvance(const ref TcpSlot s, uint segSeq,
            uint segAck, uint segWin, bool hasFin) pure @nogc nothrow
    {
        if (s.state == TcpState.SYN_RECEIVED && !hasFin)
            return true;
        if (!s.sndWlValid)
            return true;
        immutable SeqForeign w1 = SeqForeign(s.sndWl1);
        immutable SeqForeign q = SeqForeign(segSeq);
        if (w1.lt(q))
            return true;
        if (w1 != q)
            return false;
        immutable SeqForeign w2 = SeqForeign(s.sndWl2);
        immutable SeqForeign a = SeqForeign(segAck);
        return w2.lt(a) || (w2 == a && segWin > s.sndWnd);
    }

    /// Opens a passive child descriptor from a verified `deliver_in_1` output state.
    private size_t spawnPassiveChild(int listenIdx, ref const(FlatSocketState) childFs,
            ulong nowMs, ubyte[] txFrameBuf, bool isV6 = false,
            ubyte[16] localIp6 = (ubyte[16]).init, ubyte[16] peerIp6 = (ubyte[16])
            .init, const RcvOptions ro = RcvOptions.init)
    {
        TcpSlot* s = &tslots[listenIdx];
        if (s.blCount >= s.backlogLimit)
        {
            purgeDeadBacklog(s);
            if (s.blCount >= s.backlogLimit)
                return 0;
        }
        immutable int childIdx = findFreeTcpIdx();
        if (childIdx < 0)
            return 0;
        TcpSlot* c = &tslots[childIdx];
        *c = TcpSlot.init;
        if (!acquireRings(*c))
        {
            tcpFree.release(childIdx);
            return 0;
        }
        c.used = true;
        c.state = TcpState.SYN_RECEIVED;
        // A cookie grant queued by the Fast Open arm on a cookie-request
        // SYN rides to this child's SYN,ACK option (ticket 2fea09befc).
        // The listener consumes one grant per request.
        if (s.tfoPendingSet)
        {
            c.tfoGrantCookie = true;
            c.tfoGrantValue = s.tfoPendingValue;
            s.tfoPendingSet = false;
        }
        c.localIp = s.localIp;
        c.localPort = s.localPort;
        writeU16BE(c.peerIp[0 .. 2], cast(ushort)(childFs.peerIp >> 16));
        writeU16BE(c.peerIp[2 .. 4], cast(ushort)(childFs.peerIp & 0xFFFFu));
        c.peerPort = childFs.peerPort;
        c.hasPeer = true;
        if (isV6)
        {
            c.isIpv6 = true;
            c.peerIsIpv6 = true;
            c.localIp6 = localIp6;
            c.peerIp6 = peerIp6;
        }
        else if (s.isIpv6)
        {
            c.isIpv6 = true;
            c.localIp6 = s.localIp6;
        }
        // The listener path already derived the keyed ISN through
        // fsL.nextIss and the model seeded childFs.cb.iss with it
        // (ticket 3d4afcaed1). Reuse that value so shim and model agree.
        c.iss = childFs.cb.iss.raw;
        c.sndUna = SeqLocal(c.iss);
        c.sndNxt = SeqLocal(c.iss + 1);
        c.rcvNxt = childFs.cb.rcv_nxt;
        c.sndWnd = childFs.cb.snd_wnd;
        immutable ubyte wantScale = desiredRcvScale();
        if (wantScale > 0 && ro.hasWs)
        {
            c.rcvScale = wantScale;
            c.sndScale = ro.ws > 14 ? 14 : ro.ws;
            c.wscaleEnabled = true;
        }
        // The SYN that opened this child is its first window image.
        // The model seeds snd_wl1 the same way (flat.d).
        c.sndWl1 = childFs.cb.rcv_nxt.raw;
        c.sndWl2 = c.iss;
        c.sndWlValid = true;
        c.sinceMs = nowMs;
        if (childFs.cb.ts_recent.open_)
        {
            c.tsRecent = cast(uint) childFs.cb.ts_recent.openedAt;
            c.tsRecentOpen = true;
            c.tsRecentOpenedAt = childFs.tsRecentAgeStart;
        }
        addPortRef(c.localPort);
        if (isV6)
            tcpConnMap.insert(connKey6(c.localIp6, c.localPort, c.peerIp6, c.peerPort), childIdx);
        else
            tcpConnMap.insert(connKey(c.localIp, c.localPort, c.peerIp, c.peerPort), childIdx);
        ReassemblyBuf* rb = tcp_.reassemblyFor(cast(uint) childIdx);
        if (rb !is null)
            rb.reset(c.rcvNxt);
        size_t flen;
        immutable SegSend synAckRes = sendSlotSegment(*c, TCP_SYN | TCP_ACK,
                c.iss, c.rcvNxt.raw, true, null, nowMs, txFrameBuf, flen);
        armShimRexmt(c.tt_rexmt, RexmtMode.RexmtSyn, 0, nowMs);
        noteDeadline(c.tt_rexmt.deadline);
        if (synAckRes == SegSend.sinkBusy)
        {
            c.synBusyRetry = true;
            armTxBusyRetry(*c, nowMs);
        }
        syncTimerBit(childIdx);
        s.backlog[(s.blHead + s.blCount) & LISTEN_BACKLOG_MASK] = childIdx;
        s.blCount += 1;
        markEvent(FD_TCP_BASE + slotIndexOf(*s)); // backlog grew
        markEvent(FD_TCP_BASE + childIdx); // the child may already be readable
        return flen;
    }

    /// Opens an ESTABLISHED child descriptor directly from a verified stateless SYN cookie ACK.
    /// Ticket 305218a85d: takes the v6 addresses so a cookie child
    /// opened on a v6 listener carries the real quad and routes
    /// follow-up frames through the v6 map key.
    private size_t spawnCookieChild(int listenIdx, const ref Ipv4Header ipHdr,
            const ref TcpHeader th, const(ubyte)[] data, ulong nowMs,
            ubyte[] txFrameBuf, bool isV6 = false, ubyte[16] localIp6 = (ubyte[16])
            .init, ubyte[16] peerIp6 = (ubyte[16]).init)
    {
        TcpSlot* s = &tslots[listenIdx];
        if (s.blCount >= s.backlogLimit)
        {
            purgeDeadBacklog(s);
            if (s.blCount >= s.backlogLimit)
                return 0;
        }
        immutable int childIdx = findFreeTcpIdx();
        if (childIdx < 0)
            return 0;
        TcpSlot* c = &tslots[childIdx];
        *c = TcpSlot.init;
        if (!acquireRings(*c))
        {
            tcpFree.release(childIdx);
            return 0;
        }
        c.used = true;
        c.state = TcpState.ESTABLISHED;
        c.synAcked = true;
        c.localIp = s.localIp;
        c.localPort = s.localPort;
        c.peerIp = ipHdr.srcAddr;
        c.peerPort = th.srcPort();
        c.hasPeer = true;
        if (isV6)
        {
            c.isIpv6 = true;
            c.peerIsIpv6 = true;
            c.localIp6 = localIp6;
            c.peerIp6 = peerIp6;
        }
        c.iss = th.ackNum() - 1U;
        c.sndUna = SeqLocal(th.ackNum());
        c.sndNxt = SeqLocal(th.ackNum());
        c.rcvNxt = SeqForeign(th.seqNum());
        c.sndWnd = th.window();
        // This ACK completed the cookie handshake: it is the child's
        // first window image (ticket deffa899f5).
        c.sndWl1 = th.seqNum();
        c.sndWl2 = th.ackNum();
        c.sndWlValid = true;
        c.sinceMs = nowMs;
        addPortRef(c.localPort);
        if (isV6)
            tcpConnMap.insert(connKey6(c.localIp6, c.localPort, c.peerIp6, c.peerPort), childIdx);
        else
            tcpConnMap.insert(connKey(c.localIp, c.localPort, c.peerIp, c.peerPort), childIdx);
        ReassemblyBuf* rb = tcp_.reassemblyFor(cast(uint) childIdx);
        if (rb !is null)
            rb.reset(c.rcvNxt);

        size_t flen = 0;
        if (data.length > 0 && rb !is null)
        {
            immutable size_t free = c.rxRing.length > c.rxCount ? c.rxRing.length - c.rxCount : 0;
            RxRingSink sink;
            sink.slot = &tslots[childIdx];
            rb.insert(SeqForeign(th.seqNum()), data, cast(uint) free, &sink.put);
            c.rcvNxt = rb.rcvNxt;
            sendSlotSegment(*c, TCP_ACK, c.sndNxt.raw, c.rcvNxt.raw, false,
                    null, nowMs, txFrameBuf, flen);
        }

        c.tt_keep.arm(nowMs + POSIX_KEEP_IDLE_MS);
        noteDeadline(nowMs + POSIX_KEEP_IDLE_MS);
        syncTimerBit(childIdx);
        s.backlog[(s.blHead + s.blCount) & LISTEN_BACKLOG_MASK] = childIdx;
        s.blCount += 1;
        markEvent(FD_TCP_BASE + slotIndexOf(*s)); // backlog grew
        markEvent(FD_TCP_BASE + childIdx); // the child may already be readable
        return flen;
    }

    /// Opens an ESTABLISHED child descriptor directly from a SYN whose
    /// Fast Open cookie verified (ticket 2fea09befc, RFC 7413). The
    /// cookie authenticates the peer address, so the child may exist and
    /// carry the SYN data in its receive ring before the handshake's
    /// final ACK arrives. Unlike a cookie-completed child, this child
    /// has an outstanding SYN,ACK: synAcked stays false and the
    /// retransmit arm repeats the SYN,ACK until the ACK lands or the
    /// establishment clock gives up.
    ///
    /// data is the caller-capped prefix of the SYN payload: the
    /// one-MSS per-connection cap and the table early-data budget are
    /// already applied. The SYN,ACK acknowledges the delivered octets,
    /// so the client retransmits only what the caps left out.
    private size_t spawnTfoChild(int listenIdx, const ref Ipv4Header ipHdr,
            const ref TcpHeader th, const(ubyte)[] data, ulong nowMs,
            ubyte[] txFrameBuf, bool isV6, ubyte[16] localIp6,
            ubyte[16] peerIp6, const FlowTuple tuple)
    {
        TcpSlot* s = &tslots[listenIdx];
        immutable int childIdx = findFreeTcpIdx();
        if (childIdx < 0)
            return 0;
        TcpSlot* c = &tslots[childIdx];
        *c = TcpSlot.init;
        if (!acquireRings(*c))
        {
            tcpFree.release(childIdx);
            return 0;
        }
        c.used = true;
        c.state = TcpState.ESTABLISHED;
        c.tfoEarly = true;
        c.localIp = s.localIp;
        c.localPort = s.localPort;
        c.peerIp = ipHdr.srcAddr;
        c.peerPort = th.srcPort();
        c.hasPeer = true;
        if (isV6)
        {
            c.isIpv6 = true;
            c.peerIsIpv6 = true;
            c.localIp6 = localIp6;
            c.peerIp6 = peerIp6;
        }
        else if (s.isIpv6)
        {
            c.isIpv6 = true;
            c.localIp6 = s.localIp6;
        }
        // The RFC 1948 keyed seed of the passive open (ticket
        // 3d4afcaed1): the same tuple hashes to the same ISN.
        c.iss = keyedIss(tuple, nowMs);
        c.sndUna = SeqLocal(c.iss);
        c.sndNxt = SeqLocal(c.iss + 1);
        c.rcvNxt = SeqForeign(th.seqNum() + 1); // the SYN occupied one number
        c.sndWnd = th.window();
        // The SYN that opened this child is its first window image, as
        // in spawnPassiveChild (ticket deffa899f5).
        c.sndWl1 = th.seqNum() + 1;
        c.sndWl2 = c.iss;
        c.sndWlValid = true;
        c.sinceMs = nowMs;
        addPortRef(c.localPort);
        if (isV6)
            tcpConnMap.insert(connKey6(c.localIp6, c.localPort, c.peerIp6, c.peerPort), childIdx);
        else
            tcpConnMap.insert(connKey(c.localIp, c.localPort, c.peerIp, c.peerPort), childIdx);
        ReassemblyBuf* rb = tcp_.reassemblyFor(cast(uint) childIdx);
        if (rb !is null)
            rb.reset(c.rcvNxt);
        if (data.length > 0 && rb !is null)
        {
            immutable size_t free = c.rxRing.length > c.rxCount ? c.rxRing.length - c.rxCount : 0;
            RxRingSink sink;
            sink.slot = &tslots[childIdx];
            rb.insert(c.rcvNxt, data, cast(uint) free, &sink.put);
            c.rcvNxt = rb.rcvNxt;
        }
        size_t flen;
        immutable SegSend synAckRes = sendSlotSegment(*c, TCP_SYN | TCP_ACK,
                c.iss, c.rcvNxt.raw, true, null, nowMs, txFrameBuf, flen);
        armShimRexmt(c.tt_rexmt, RexmtMode.RexmtSyn, 0, nowMs);
        noteDeadline(c.tt_rexmt.deadline);
        if (synAckRes == SegSend.sinkBusy)
        {
            c.synBusyRetry = true;
            armTxBusyRetry(*c, nowMs);
        }
        c.tt_keep.arm(nowMs + POSIX_KEEP_IDLE_MS);
        noteDeadline(nowMs + POSIX_KEEP_IDLE_MS);
        syncTimerBit(childIdx);
        s.backlog[(s.blHead + s.blCount) & LISTEN_BACKLOG_MASK] = childIdx;
        s.blCount += 1;
        markEvent(FD_TCP_BASE + slotIndexOf(*s)); // backlog grew
        markEvent(FD_TCP_BASE + childIdx); // the child may already be readable
        return flen;
    }

    /// Picks the seq, ack, and flags fields for the reset that answers
    /// a segment that matches no connection, or a non-SYN or
    /// ACK-bearing input at a listener (tickets a88e963834 and
    /// 7b37cd9e5b). RFC 793 Section 3.4 group 1 and RFC 9293
    /// Section 3.10.7.1 select these fields to make the reset acceptable
    /// to the sender of the offending segment. An input with the ACK
    /// flag gets <SEQ=SEG.ACK><CTL=RST>. Every other input gets
    /// <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>. SEG.LEN is the
    /// sequence space the input occupies: payload plus SYN plus FIN.
    /// A kernel peer in SYN-SENT keeps only a reset whose ACK field
    /// acknowledges its SYN (RFC 793 Section 3.4, reset processing).
    /// The old bare seq-0 answer failed that check. The peer dropped
    /// the reset and retransmitted the SYN to its deadline.
    /// Model divergence note (ticket a88e963834): the pinned model
    /// derives the same fields in make_rst_segment_from_seg
    /// (TCP1_auxFns.lem 1503), but it counts only SYN into SEG.LEN,
    /// never FIN. A FIN-bearing no-ACK input at a closed port is the
    /// one class where this fast path answers one above the Lem rule.
    /// No pinned rule covers these answers: no TCB exists, so the
    /// model never sees the input. The model-driven in-stack paths
    /// (deliver_in_3b reset, tcp_drop_and_close) keep their pinned
    /// rules unchanged.
    private static void rstAnswerFields(const ref TcpHeader th,
            const(ubyte)[] data, out uint seq, out uint ack, out ubyte flags) @nogc nothrow
    {
        if (th.isAck())
        {
            seq = th.ackNum();
            ack = 0;
            flags = TCP_RST;
            return;
        }
        uint segLen = cast(uint) data.length;
        if (th.isSyn())
            segLen += 1;
        if (th.isFin())
            segLen += 1;
        seq = 0;
        ack = SeqForeign(th.seqNum()).add(segLen).raw;
        flags = cast(ubyte)(TCP_RST | TCP_ACK);
    }

    /// Socket-level TCP input routed through flat CTFE `deliver_in_1/2/3/4`
    /// and RFC 5961 RST evaluation. Writes at most one reply frame.
    private size_t tcpSlotEvent(int idx, bool isListener, const ref Ipv4Header ipHdr,
            const ref TcpHeader th, const ref RcvOptions ro, const(ubyte)[] data,
            ulong nowMs, ubyte[] txFrameBuf, bool isV6 = false,
            ubyte[16] v6Local = (ubyte[16]).init, ubyte[16] v6Peer = (ubyte[16]).init)
    {
        TcpSlot* s = &tslots[idx];
        if (s.listenerChildCloseRst)
            return 0; // a listener-close RST owns this slot until acceptance
        markEvent(FD_TCP_BASE + idx); // any accepted segment may move ready state
        if (s.appClosed && data.length > 0 && !th.isRst() && !th.isSyn()
                && (s.state == TcpState.ESTABLISHED || s.state == TcpState.CLOSE_WAIT
                    || s.state == TcpState.FIN_WAIT_1 || s.state == TcpState.CLOSING
                    || s.state == TcpState.LAST_ACK
                    || s.state == TcpState.FIN_WAIT_2 || s.state == TcpState.TIME_WAIT)
                && SeqForeign(th.seqNum()).add(cast(uint) data.length).gt(s.rcvNxt))
        {
            // deliver_in_3b: only new data after the owning thread is gone
            // closes the socket. RST and SYN inputs stay on their own paths.
            // make_rst_segment_from_seg uses the input ACK to choose the
            // output ACK flag and both sequence numbers.
            immutable bool inputAck = th.isAck();
            s.rstPending = true;
            s.rstTimeoutClose = false;
            s.rstRetries = 0;
            s.listenerChildCloseRst = false;
            s.rstFlags = inputAck ? cast(ubyte) TCP_RST : cast(ubyte)(TCP_RST | TCP_ACK);
            s.rstSeq = inputAck ? th.ackNum() : 0;
            s.rstAck = inputAck ? 0 : SeqForeign(th.seqNum()).add(cast(uint) data.length).raw;
            size_t flen;
            sendPendingRst(idx, nowMs, txFrameBuf, flen);
            return flen;
        }
        if (s.state == TcpState.FIN_WAIT_2)
            armFinWait2(*s, idx, nowMs);
        FlatSegmentIn fseg = makeFlatSegIn(ipHdr, th, ro, data);

        // RST: RFC 5961 section 3.2 placement rules via flatEvalRst (ticket 325b4ac12b).
        if (th.isRst())
        {
            if (isListener)
                return 0;
            FlatSocketState fs = makeFlatSlotState(*s, nowMs);
            FlatSegmentOut fsegOut;
            FlatTransitionResult fres;
            immutable FlatRstAction act = modelEvalRst(fs, fseg, fsegOut, fres);
            // The model consumes the RFC 5961 section 4 budget inside
            // flatEvalRst. Store the stamp back so the slot and the
            // next model view agree. [Ticket b95ce8f8d8]
            s.lastChallengeAckMs = fs.lastChallengeAckMs;
            if (act == FlatRstAction.reset)
            {
                if (s.appClosed)
                {
                    releaseSlot(idx);
                    return 0;
                }
                s.softError = s.state == TcpState.SYN_SENT
                    ? SocketError.connRefused : SocketError.connReset;
                if (s.state == TcpState.SYN_SENT && s.tfoClientActive)
                {
                    if (s.tfoClientCookieLen > 0)
                    {
                        tfoCacheForget(s.peerIsIpv6, s.peerIp, s.peerIp6);
                        tfoStats.clientCookieForgotten += 1;
                    }
                    s.tfoClientActive = false;
                    s.tfoClientRequest = false;
                    s.tfoClientCookieLen = 0;
                    s.tfoSynDataLen = 0;
                    s.tfoSynNeverSent = false;
                }
                detachWireConn(idx);
                s.state = TcpState.CLOSED;
                s.rxHead = 0;
                s.rxCount = 0;
                s.txHead = 0;
                s.txCount = 0;
                s.txSent = 0;
                s.keepProbes = 0;
                s.persistIntvlMs = 0;
                s.finPumpProbes = 0;
                s.txRetryProbes = 0;
                s.rstPending = false;
                s.rstTimeoutClose = false;
                s.rstRetries = 0;
                clearSlotTimers(idx);
                return 0;
            }
            if (act == FlatRstAction.challengeAck && fres.hasSegmentOut)
            {
                size_t flen;
                sendSlotSegment(*s, TCP_ACK, s.sndNxt.raw, s.rcvNxt.raw,
                        false, null, nowMs, txFrameBuf, flen);
                return flen;
            }
            return 0;
        }

        // LISTEN: under loadLevel >= 2 with synCookieEnabled, gate SYNs and cookie ACKs statelessly.
        if (isListener)
        {
            // TCP Fast Open server arm (ticket 2fea09befc, RFC 7413).
            // Like the cookie gate below, this is an explicit extension
            // arm beside the generated Netsem transitions: the pinned
            // model does not synthesize option kind 34. The arm acts on
            // a bare SYN that lands on a listener armed with
            // setsockopt(TCP_FASTOPEN). Past the cookie load level the
            // arm steps aside, so the plain or cookie handshake answers
            // exactly as the load-adaptive cookie listener decides.
            // RFC 7413 4.1.1: a Fast Open option outside a SYN is
            // ignored. Only this bare-SYN test reads the parse.
            if (s.tfoBacklog > 0 && th.isSyn() && !th.isAck() && !th.isFin()
                    && !(policy_ !is null && policy_.loadLevel >= 2))
            {
                auto tfoTuple = isV6 ? connKey6(v6Local, th.dstPort(), v6Peer, th.srcPort()) : connKey(ipHdr.dstAddr,
                        th.dstPort(), ipHdr.srcAddr, th.srcPort());
                // One grant per request SYN. A stale grant must never
                // ride a later child: clear before this SYN's decision
                // (ticket 2fea09befc).
                s.tfoPendingSet = false;
                if (ro.tfoRequest)
                {
                    // A cookie request: the plain model spawn below
                    // opens the child, and the child answers the SYN,ACK
                    // with the stateless cookie (RFC 7413 4.2.1). The
                    // grant rides the listener slot through the spawn.
                    // One SYN, one grant.
                    immutable ulong grant = policy_ !is null ? generateTfoCookie(*policy_,
                            tfoTuple, nowMs) : generateTfoCookieDefault(tfoTuple, nowMs);
                    tfoCookieToBytes(grant, s.tfoPendingValue);
                    s.tfoPendingSet = true;
                    tfoStats.cookieIssued += 1;
                }
                else if (ro.tfoCookieSet)
                {
                    // The parser keeps at most 8 cookie octets. Longer
                    // cookies record their length only, and length
                    // verification rejects them (RFC 7413 4.1.1).
                    immutable size_t wireLen = ro.tfoCookieLen;
                    immutable size_t kept = wireLen > 8 ? 8 : wireLen;
                    immutable ulong cookie = tfoCookieFromBytes(ro.tfoCookie[0 .. kept]);
                    immutable bool cookieOk = policy_ !is null ? verifyTfoCookie(*policy_,
                            tfoTuple, cookie, ro.tfoCookieLen, nowMs) : verifyTfoCookieDefault(tfoTuple,
                            cookie, ro.tfoCookieLen, nowMs);
                    if (!cookieOk)
                    {
                        // Invalid or expired cookie: complete the normal
                        // handshake and discard the early data
                        // (RFC 7413 3.2.2). The model path below answers
                        // the SYN, and it never carries the SYN payload
                        // into the child.
                        tfoStats.cookieRejected += 1;
                    }
                    else
                    {
                        // A full queue or slot exhaustion is not a cookie
                        // failure: the plain path below answers exactly as
                        // it answers any SYN over the backlog.
                        if (s.blCount >= s.backlogLimit)
                            purgeDeadBacklog(s);
                        if (s.blCount < s.backlogLimit)
                        {
                            // The per-connection cap is one MSS: the SYN
                            // payload above the negotiated (or family
                            // default) MSS leaves the early path and waits
                            // for the client retransmission, so the child
                            // ring keeps its ordinary flow-control shape.
                            immutable ushort tfoMss = ro.hasMss ? ro.mss
                                : cast(ushort)(isV6 ? POSIX_TCP6_MSS : POSIX_TCP_MSS);
                            size_t take = data.length < tfoMss ? data.length : tfoMss;
                            if (take > 0 && !tfoBudgetTake(take, nowMs))
                            {
                                tfoStats.earlyDataDropped += 1;
                                take = 0;
                            }
                            immutable size_t flen = spawnTfoChild(idx, ipHdr, th, data[0 .. take],
                                    nowMs, txFrameBuf, isV6, v6Local, v6Peer, tfoTuple);
                            if (flen > 0)
                            {
                                tfoStats.earlyAccepted += 1;
                                tfoStats.earlyDataBytes += take;
                                return flen;
                            }
                        }
                    }
                }
                // No option, or an ignored kind-34 shape: the SYN rides
                // the plain listener path below, exactly as a Fast
                // Open-unaware client sent it.
            }

            // A SYN,ACK is never a cookie request and never a cookie
            // completion. It leaves the gate to the shared RST rule
            // below (ticket 7b37cd9e5b).
            if (policy_ !is null && policy_.synCookieEnabled
                    && policy_.loadLevel >= 2 && !(th.isSyn() && th.isAck()))
            {
                // Ticket 305218a85d: the cookie tuple is dual-stack.
                // The old v4-only tuple came from the synthetic IPv4
                // header, so every v6 client hashed to one colliding
                // key. The v6 tuple carries the real addresses, and
                // computeSynCookieIsn already domain-separates v6
                // inputs ("NK6C").
                auto synTuple = isV6 ? connKey6(v6Local, th.dstPort(), v6Peer, th.srcPort()) : connKey(ipHdr.dstAddr,
                        th.dstPort(), ipHdr.srcAddr, th.srcPort());
                if (th.isAck() && !th.isSyn() && !th.isFin())
                {
                    ushort cookieMss;
                    if (verifySynCookie(*policy_, synTuple, th.seqNum() - 1U,
                            th.ackNum() - 1U, nowMs, cookieMss))
                    {
                        policy_.stats.synCookieValid += 1;
                        return spawnCookieChild(idx, ipHdr, th, data, nowMs,
                                txFrameBuf, isV6, v6Local, v6Peer);
                    }
                    policy_.stats.synCookieInvalid += 1;
                    return 0;
                }
                if (th.isSyn() && !th.isAck() && !th.isFin())
                {
                    immutable ushort synMss = ro.hasMss ? ro.mss : cast(ushort) POSIX_TCP_MSS;
                    uint cookieIsn;
                    if (generateSynCookie(*policy_, synTuple, th.seqNum(),
                            synMss, nowMs, cookieIsn))
                    {
                        // Ticket 305218a85d: the answer must match the
                        // input family. The old builder emitted an
                        // IPv4 frame for a v6 SYN; the IPv4 route
                        // failed on the v6 peer and the frame never
                        // reached the wire, so the v6 listener
                        // black-holed every new connection under
                        // cookie load while the counter still counted
                        // a send.
                        size_t flen;
                        if (isV6)
                            buildTcpSegmentV6(v6Local, v6Peer, th.dstPort(), th.srcPort(),
                                    cookieIsn, th.seqNum() + 1U, TCP_SYN | TCP_ACK,
                                    65_535, true, null, nowMs, txFrameBuf, flen);
                        else
                            buildTcpSegment(ipHdr.dstAddr, ipHdr.srcAddr, th.dstPort(),
                                    th.srcPort(), cookieIsn, th.seqNum() + 1U, TCP_SYN | TCP_ACK,
                                    65_535, true, null, 0, nowMs, txFrameBuf, flen);
                        policy_.stats.synCookieSent += 1;
                        return flen;
                    }
                    return 0;
                }
                // Ticket 81d20a4f14: a no-flag, FIN-only, or ACK+FIN
                // input is neither a cookie request nor a cookie
                // completion. It falls to the shared RST rule below.
                // Cookie load then answers the same fields the same
                // listener answers without it. A silent drop here
                // would black-hole the sender exactly when the server
                // is busiest.
            }

            // Every listener input that bears no SYN, or that bears the
            // ACK flag, matches no connection here. rstAnswerFields
            // derives the answer: RFC 9293 Section 3.10.7.2 answers any
            // ACK-bearing input in LISTEN with <SEQ=SEG.ACK><CTL=RST>.
            // Its second step reads: "Any acknowledgment is bad if it
            // arrives on a connection still in the LISTEN state. An
            // acceptable reset segment should be formed for any
            // arriving ACK-bearing segment." A bare SYN goes to the
            // model path below.
            // Model divergence note (ticket 7b37cd9e5b): the pinned
            // model covers a bad SYN/ACK flag mix at LISTEN in
            // deliver_in_1b (TCP1_hostLTS.lem 14876). Its dropwithreset
            // arm fires only when the input has ACK and not SYN
            // (line 14949), so the pinned rule silently drops a
            // SYN,ACK. This fast path follows the RFC instead and ends
            // the sender's half-open socket on a stray SYN,ACK from a
            // lost connection. No TCB exists at a listener answer, so
            // the model never sees these inputs and no pinned rule
            // emits this reset. The SYN-cookie gate above keeps cookie
            // requests and completions on their own path. It routes a
            // SYN,ACK down to this rule (ticket 7b37cd9e5b), and every
            // mix it does not consume (no flags, FIN-only, ACK+FIN)
            // falls here too (ticket 81d20a4f14). The pinned
            // deliver_in_1b guard accepts those no-ACK mixes as well,
            // but its reset arm needs ACK, so the pinned rule drops
            // them in silence. This path keeps answering them with the
            // reset the closed-port rule established (RFC 793
            // Section 3.4, group 1), under cookie load and without.
            if (!th.isSyn() || th.isAck())
            {
                uint rstSeq, rstAck;
                ubyte rstFlags;
                rstAnswerFields(th, data, rstSeq, rstAck, rstFlags);
                size_t flen;
                if (isV6)
                    buildTcpSegmentV6(v6Local, v6Peer, th.dstPort(), th.srcPort(),
                            rstSeq, rstAck, rstFlags, 0, false, null, nowMs, txFrameBuf, flen);
                else
                {
                    ubyte[4] srcIp = ipHdr.dstAddr;
                    buildTcpSegment(srcIp, ipHdr.srcAddr, th.dstPort(),
                            th.srcPort(), rstSeq, rstAck, rstFlags, 0, false,
                            null, 0, nowMs, txFrameBuf, flen);
                }
                return flen;
            }
            if (s.blCount >= s.backlogLimit)
                purgeDeadBacklog(s);
            FlatSocketState fsL = makeFlatSlotState(*s, nowMs);
            fsL.st = TcpState.LISTEN;
            fsL.hasFid = true;
            fsL.listenBacklog = cast(uint) s.blCount;
            fsL.listenBacklogMax = cast(uint) s.backlogLimit;
            // RFC 1948 keyed child ISN (ticket 3d4afcaed1). Derive it
            // from the SYN's concrete 4-tuple; the model seeds the
            // child cb.iss from this field, and spawnPassiveChild
            // reads that seed back, so both views stay identical.
            fsL.nextIss = keyedIss(isV6 ? connKey6(v6Local, th.dstPort(), v6Peer,
                    th.srcPort()) : connKey(ipHdr.dstAddr, th.dstPort(),
                    ipHdr.srcAddr, th.srcPort()), nowMs);
            immutable size_t lBufLen = effectiveRingBytes();
            fsL.rcvBuf = lBufLen > 65_535 ? 65_535u : cast(uint) lBufLen;
            fsL.cb.t_advmss.present = true;
            fsL.cb.t_advmss.value = isV6 ? POSIX_TCP6_MSS : POSIX_TCP_MSS;
            FlatSocketState childFs;
            FlatSegmentOut fsegOut;
            immutable FlatTransitionResult fres = modelDeliverIn1(fsL, fseg, childFs, fsegOut);
            if (!fres.matched || !fres.spawnedChild)
                return 0;
            return spawnPassiveChild(idx, childFs, nowMs, txFrameBuf, isV6, v6Local, v6Peer, ro);
        }

        // Active slot: dispatch deliver_in_2 (SYN_SENT) or deliver_in_3 (connected).
        // Ticket 7aaa4d588c: ESTABLISHED in-order fast path ahead of the
        // FlatSocketState construction. The class: established slot, ACK
        // flag set, no SYN/FIN/RST, seq meets rcv_nxt, no timestamp,
        // PAWS window closed, ack no newer than snd_nxt. Data is taken
        // only when the reassembly queue is empty and the RX ring holds
        // it whole. For this class the model outcome is known: state
        // stays ESTABLISHED, the ack applies as below, delivered data
        // advances rcv_nxt, and the acknowledgement is held or sent by
        // the same delayed-ACK rule. Guards reject every other input to
        // the model path below; the conformance corpus and the packetdrill
        // replays cross-check the equivalence on real sequences.
        if (s.state == TcpState.ESTABLISHED && th.isAck() && !th.isSyn()
                && !th.isFin() && !th.isRst())
        {
            // profFastTry/Hit/DataHit count the class, the taken path,
            // and the data class; the sample PROF line reports them.
            profFastTry += 1;
            bool pawsFastOk = true;
            uint fastRecent = s.tsRecent;
            bool fastRecentOpen = s.tsRecentOpen;
            ulong fastRecentAt = s.tsRecentOpenedAt;
            if (ro.hasTs)
                pawsFastOk = pawsAccept(fastRecent, fastRecentOpen,
                        fastRecentAt, true, ro.tsval, nowMs, TCPTV_PAWS_MS);
            if (th.seqNum() != s.rcvNxt.raw || !pawsFastOk)
            {
                // Guard miss: the model path below decides.
            }
            else
            {
                // The model's PAWS gate runs before its keep-alive
                // refresh: an accepted timestamp advances ts_recent
                // through the same refs the model updates; a stale
                // one drops the segment before anything else moves.
                if (ro.hasTs)
                {
                    s.tsRecent = fastRecent;
                    s.tsRecentOpen = true;
                    s.tsRecentOpenedAt = fastRecentAt;
                }
                immutable uint fastAck = th.ackNum();
                immutable SeqLocal ackSeq = SeqLocal(fastAck);
                immutable bool ackOk = (ackSeq.gt(s.sndUna) || ackSeq == s.sndUna)
                    && !ackSeq.gt(s.sndNxt);
                immutable size_t freeFast = s.rxRing.length > s.rxCount
                    ? s.rxRing.length - s.rxCount : 0;
                ReassemblyBuf* rbFast = data.length > 0 ? tcp_.reassemblyFor(cast(uint) idx) : null;
                const bool reasmOk = data.length == 0 || (rbFast !is null
                        && !rbFast.hasOutOfOrder() && data.length <= freeFast);
                if (ackOk && reasmOk)
                {
                    profFastHit += 1;
                    // Keepalive re-arm, as applyBlock does for every model
                    // deliver_in_3 match.
                    s.keepProbes = 0;
                    s.tt_keep.arm(nowMs + POSIX_KEEP_IDLE_MS);
                    noteDeadline(nowMs + POSIX_KEEP_IDLE_MS);
                    syncTimerBit(idx);
                    // Ack and window mirror of the isAck block below.
                    immutable uint fastPriorUna = s.sndUna.raw;
                    immutable uint fastPriorFlight = s.sndNxt.raw >= s.sndUna.raw
                        ? (s.sndNxt.raw - s.sndUna.raw) : 0;
                    advanceAck(*s, fastAck, nowMs);
                    syncTimerBit(idx);
                    immutable uint fastAcked = s.sndUna.raw >= fastPriorUna
                        ? (s.sndUna.raw - fastPriorUna) : 0;
                    if (fastAcked > 0)
                    {
                        markEvent(FD_TCP_BASE + idx);
                        immutable size_t fMss = s.peerIsIpv6 ? POSIX_TCP6_MSS : POSIX_TCP_MSS;
                        applyCcAck(*s, fastAcked, fastPriorFlight, fastAck, nowMs, fMss);
                        if (s.txCount > s.txSent)
                            markTxPending(idx);
                    }
                    else if (data.length == 0 && s.txSent > 0 && fastAck == s.sndUna.raw)
                    {
                        immutable size_t fMss = s.peerIsIpv6 ? POSIX_TCP6_MSS : POSIX_TCP_MSS;
                        if (applyCcDupAck(*s, fastPriorFlight, nowMs, fMss))
                        {
                            size_t rlen;
                            rexmitSlot(*s, nowMs, txFrameBuf, rlen);
                            if (rlen > 0)
                                return rlen;
                        }
                    }
                    // RFC 793 3.9 through the same tracking pair as
                    // the isAck block: without a newer window image
                    // the window stands (ticket deffa899f5).
                    immutable uint fastSegWin = s.wscaleEnabled
                        ? scaleWindow(th.window(), s.sndScale) : th.window();
                    if (windowMayAdvance(*s, th.seqNum(), fastAck, fastSegWin,
                            (th.flags & TCP_FIN) != 0))
                    {
                        s.sndWnd = fastSegWin;
                        s.sndWl1 = th.seqNum();
                        s.sndWl2 = fastAck;
                        s.sndWlValid = true;
                    }
                    if (s.sndWnd == 0 && s.txCount > s.txSent && !s.tt_persist.armed)
                    {
                        armPersist(*s, nowMs);
                        syncTimerBit(idx);
                    }
                    else if (s.tt_persist.armed && s.sndWnd > 0)
                    {
                        // Ticket 2b0ac86a6b: a deferred close keeps the
                        // timer as its drain pump; plain persist timers
                        // stop on the reopen.
                        if (s.finPending && s.txCount > s.txSent)
                        {
                            s.persistIntvlMs = POSIX_FIN_PUMP_MS;
                            s.tt_persist.arm(nowMs + POSIX_FIN_PUMP_MS);
                            noteDeadline(nowMs + POSIX_FIN_PUMP_MS);
                        }
                        else
                        {
                            s.tt_persist.clear();
                            s.persistIntvlMs = 0;
                        }
                        syncTimerBit(idx);
                    }
                    // In-order data straight into the RX ring, the first
                    // branch of ReassemblyBuf.insert with an empty queue.
                    if (data.length > 0)
                    {
                        if (!s.rxShutdown)
                            ringPush(s.rxRing, s.rxHead, s.rxCount, data);
                        s.rcvNxt = s.rcvNxt.add(cast(uint) data.length);
                        rbFast.rcvNxt = s.rcvNxt;
                    }
                    // Output: one frame per input frame. Delivered data
                    // owes an acknowledgement, held under the delayed-ACK
                    // rule like the full path. A queued response segment
                    // may take the slot instead when the ack is held: it
                    // carries the same rcv_nxt a later ACK would.
                    if (data.length > 0)
                    {
                        profFastDataHit += 1;
                        immutable bool defer = !shouldAckImmediately(false,
                                false, cast(uint)(s.delackSegs + 1), ackPolicy_);
                        if (defer)
                        {
                            s.pendingAck = true;
                            if (s.delackSegs < ubyte.max)
                                s.delackSegs += 1;
                            s.tt_delack.arm(nowMs + ackPolicy_.delackTimeoutMs);
                            noteDeadline(nowMs + ackPolicy_.delackTimeoutMs);
                            syncTimerBit(idx);
                            if (s.txCount > s.txSent && s.sndWnd > 0)
                            {
                                size_t flenFast;
                                bool fastBusy;
                                // Ticket b2f72f1c7e: the call also hands
                                // out an ARP request frame; check the
                                // length, not the flush result.
                                immutable bool flushed = flushSegment(idx,
                                        nowMs, txFrameBuf, flenFast, fastBusy);
                                if (flushed || flenFast > 0)
                                    return flenFast;
                            }
                            return 0;
                        }
                        if (s.txCount > s.txSent && s.sndWnd > 0)
                        {
                            size_t flenFast;
                            bool fastBusy;
                            immutable bool flushed = flushSegment(idx, nowMs,
                                    txFrameBuf, flenFast, fastBusy);
                            if (flushed || flenFast > 0)
                                return flenFast;
                        }
                        size_t flenData;
                        sendSlotSegment(*s, TCP_ACK, s.sndNxt.raw, s.rcvNxt.raw,
                                false, null, nowMs, txFrameBuf, flenData);
                        return flenData;
                    }
                    if (s.txCount > s.txSent && s.sndWnd > 0)
                    {
                        size_t flenFast;
                        bool fastBusy;
                        // Ticket b2f72f1c7e: an ARP request frame from
                        // the call also counts as output.
                        flushSegment(idx, nowMs, txFrameBuf, flenFast, fastBusy);
                        if (flenFast > 0)
                            return flenFast;
                    }
                    return 0;
                }
            }
        }
        // SYN_RECEIVED bare SYN retransmit: repeat SYN,ACK only when seq matches irs.
        // Handle before makeFlatSlotState because makeFlatSlotState sets cb.irs = rcvNxt
        // (irs + 1), which caused flatDeliverIn3Step to drop valid irs SYNs while letting
        // shifted irs + 1 SYNs through.
        if (s.state == TcpState.SYN_RECEIVED && th.isSyn() && !th.isAck())
        {
            size_t flen = 0;
            if (th.seqNum() == s.rcvNxt.raw - 1)
            {
                immutable SegSend synRes = sendSlotSegment(*s, TCP_SYN | TCP_ACK,
                        s.sndNxt.raw - 1, s.rcvNxt.raw, true, null, nowMs, txFrameBuf, flen);
                if (synRes == SegSend.sinkBusy)
                {
                    s.synBusyRetry = true;
                    armTxBusyRetry(*s, nowMs);
                    syncTimerBit(idx);
                }
                return flen;
            }
            // RFC 5961 Section 4.2: an unexpected SYN whose sequence does not
            // match irs must not elicit a duplicate SYN,ACK. Send a challenge
            // ACK. RFC 5961 section 4 throttles it with the same shared
            // per-connection budget as the RST path. Past budget, send
            // nothing. [Ticket b95ce8f8d8]
            if (!flatAllowChallengeAck(s.lastChallengeAckMs, nowMs))
                return 0;
            sendSlotSegment(*s, TCP_ACK, s.sndNxt.raw, s.rcvNxt.raw, false,
                    null, nowMs, txFrameBuf, flen);
            return flen;
        }

        FlatSocketState fs = makeFlatSlotState(*s, nowMs);
        FlatSegmentOut fsegOut;
        immutable FlatTransitionResult fres = modelDeliverSegment(fs, fseg, fsegOut);
        if (!fres.matched || fres.pawsDropped)
            return 0;

        if (fs.cb.ts_recent.open_)
        {
            s.tsRecent = cast(uint) fs.cb.ts_recent.openedAt;
            s.tsRecentOpen = true;
            s.tsRecentOpenedAt = fs.tsRecentAgeStart;
        }

        s.keepProbes = 0;
        s.tt_keep.arm(nowMs + POSIX_KEEP_IDLE_MS);
        noteDeadline(nowMs + POSIX_KEEP_IDLE_MS);
        syncTimerBit(idx);

        // SYN_SENT -> ESTABLISHED or SYN_RECEIVED (deliver_in_2).
        if (s.state == TcpState.SYN_SENT)
        {
            s.rcvNxt = fs.cb.rcv_nxt;
            ReassemblyBuf* rb = tcp_.reassemblyFor(cast(uint) idx);
            if (rb !is null)
                rb.reset(s.rcvNxt);
            immutable bool wasTfoClient = s.tfoClientActive;
            immutable size_t hadSynData = s.tfoSynDataLen;
            immutable bool hadCookie = s.tfoClientCookieLen > 0;
            uint ackedEarly = 0;
            if (fres.ackAdvanced)
            {
                if (s.rcvScale > 0 && ro.hasWs)
                {
                    s.sndScale = ro.ws > 14 ? 14 : ro.ws;
                    s.wscaleEnabled = true;
                }
                s.sndWnd = fs.cb.snd_wnd;
                // The model seeds the pair on this transition
                // (flat.d SYN-SENT): seed the slot to match.
                s.sndWl1 = fs.cb.snd_wl1.raw;
                s.sndWl2 = fs.cb.snd_wl2.raw;
                s.sndWlValid = true;
                immutable uint priorUna = s.sndUna.raw;
                advanceAck(*s, th.ackNum(), nowMs);
                immutable uint delta = s.sndUna.raw - priorUna;
                if (delta > 1)
                    ackedEarly = delta - 1;
            }
            s.state = fres.nextState;
            // deliver_in_2 clears tt_conn_est for both ESTABLISHED and
            // the simultaneous-open SYN_RECEIVED transition.
            s.tt_conn_est.clear();
            if (wasTfoClient && fres.nextState == TcpState.ESTABLISHED && fres.ackAdvanced)
            {
                if (ro.tfoCookieSet && ro.tfoCookieLen >= 4 && ro.tfoCookieLen <= 16
                        && (ro.tfoCookieLen & 1) == 0)
                {
                    if (tfoCacheStore(s.peerIsIpv6, s.peerIp, s.peerIp6,
                            ro.tfoCookie[0 .. ro.tfoCookieLen], nowMs))
                        tfoStats.clientCookiesStored += 1;
                }
                else if (hadCookie && ackedEarly == 0)
                {
                    tfoCacheForget(s.peerIsIpv6, s.peerIp, s.peerIp6);
                    tfoStats.clientCookieForgotten += 1;
                }
                if (hadSynData > 0 && ackedEarly < hadSynData)
                {
                    s.sndNxt = s.sndUna;
                    s.txSent = 0;
                    markTxPending(idx);
                }
                s.tfoClientActive = false;
                s.tfoClientRequest = false;
                s.tfoClientCookie = s.tfoClientCookie.init;
                s.tfoClientCookieLen = 0;
                s.tfoSynDataLen = 0;
                s.tfoSynNeverSent = false;
                if (data.length > 0 && !s.rxShutdown && rb !is null)
                {
                    immutable size_t free = s.rxRing.length > s.rxCount
                        ? s.rxRing.length - s.rxCount : 0;
                    RxRingSink sink;
                    sink.slot = &tslots[idx];
                    rb.insert(s.rcvNxt, data, cast(uint) free, &sink.put);
                    s.rcvNxt = rb.rcvNxt;
                }
                markEvent(FD_TCP_BASE + idx);
            }
            syncTimerBit(idx);
            size_t flen = 0;
            if (fres.hasSegmentOut)
            {
                // RFC 793 section 3.4: every SYN,ACK advertises the
                // maximum segment size. The flat model sets that flag
                // for the passive open, so a SYN,ACK that answers a
                // crossing SYN in SYN-SENT asks for the pinned option
                // here (ticket e8728d0db0).
                immutable bool withOpts = fsegOut.hasMss || (fsegOut.flags & TCP_SYN) != 0;
                immutable uint ackVal = (wasTfoClient && data.length > 0)
                    ? s.rcvNxt.raw : fsegOut.ack;
                sendSlotSegment(*s, fsegOut.flags, fsegOut.seq, ackVal,
                        withOpts, null, nowMs, txFrameBuf, flen);
            }
            return flen;
        }

        // Acknowledgements advance sndUna, refresh window, and drive persist/FIN-ACK.
        // Ticket 9149813262: the piggyback flush waits until the
        // inbound handling below has run. A flush frame carries the
        // post-segment rcv_nxt, so it still replaces the model ACK.
        bool ackFlush = false;
        if (th.isAck())
        {
            immutable uint slowPriorUna = s.sndUna.raw;
            immutable uint slowPriorFlight = s.sndNxt.raw >= s.sndUna.raw
                ? (s.sndNxt.raw - s.sndUna.raw) : 0;
            advanceAck(*s, th.ackNum(), nowMs);
            syncTimerBit(idx);
            immutable uint slowAcked = s.sndUna.raw >= slowPriorUna ? (s.sndUna.raw - slowPriorUna)
                : 0;
            if (slowAcked > 0)
            {
                markEvent(FD_TCP_BASE + idx);
                immutable size_t sMss = s.peerIsIpv6 ? POSIX_TCP6_MSS : POSIX_TCP_MSS;
                applyCcAck(*s, slowAcked, slowPriorFlight, th.ackNum(), nowMs, sMss);
                if (s.txCount > s.txSent)
                    markTxPending(idx);
            }
            else if (data.length == 0 && s.txSent > 0
                    && th.ackNum() == s.sndUna.raw && s.state == TcpState.ESTABLISHED)
            {
                immutable size_t sMss = s.peerIsIpv6 ? POSIX_TCP6_MSS : POSIX_TCP_MSS;
                if (applyCcDupAck(*s, slowPriorFlight, nowMs, sMss))
                {
                    size_t rlen;
                    rexmitSlot(*s, nowMs, txFrameBuf, rlen);
                    if (rlen > 0)
                        return rlen;
                }
            }
            // Ticket 356480eee1: ignore window updates on segments whose
            // sequence number falls outside the receive window or whose
            // acknowledgement exceeds sndNxt.
            immutable uint freeWin = cast(uint)(s.rxRing.length > s.rxCount
                    ? s.rxRing.length - s.rxCount : 0);
            immutable uint maxWin = s.wscaleEnabled ? scaleWindow(65_535, s.rcvScale) : 65_535u;
            immutable uint rcvWnd = freeWin > maxWin ? maxWin : freeWin;
            immutable uint segSeqLen = cast(uint)(data.length + ((th.flags & TCP_FIN) != 0 ? 1 : 0));
            immutable bool ackAcceptable = !SeqLocal(th.ackNum()).gt(s.sndNxt);
            immutable bool seqAcceptable = recvAcceptable(s.rcvNxt, rcvWnd,
                    SeqForeign(th.seqNum()), segSeqLen);
            immutable uint segWin = s.wscaleEnabled ? scaleWindow(th.window(),
                    s.sndScale) : th.window();
            if (ackAcceptable && seqAcceptable && windowMayAdvance(*s,
                    th.seqNum(), th.ackNum(), segWin, (th.flags & TCP_FIN) != 0))
            {
                s.sndWnd = segWin;
                s.sndWl1 = th.seqNum();
                s.sndWl2 = th.ackNum();
                s.sndWlValid = true;
            }
            if (s.sndWnd == 0 && s.txCount > s.txSent && !s.tt_persist.armed)
            {
                armPersist(*s, nowMs);
                syncTimerBit(idx);
            }
            else if (s.tt_persist.armed && s.sndWnd > 0)
            {
                // Ticket 2b0ac86a6b: the deferred-close pump survives
                // the window reopen; plain persist timers stop.
                if (s.finPending && s.txCount > s.txSent)
                {
                    s.persistIntvlMs = POSIX_FIN_PUMP_MS;
                    s.tt_persist.arm(nowMs + POSIX_FIN_PUMP_MS);
                    noteDeadline(nowMs + POSIX_FIN_PUMP_MS);
                }
                else
                {
                    s.tt_persist.clear();
                    s.persistIntvlMs = 0;
                }
                syncTimerBit(idx);
            }
            // Ticket 7aaa4d588c (from ticket f68a61f8b4 run 3): an ACK
            // with queued bytes must flush the next ring segment. The
            // persist branch covers a window that just opened; this
            // covers space that already existed. One frame per input
            // frame: the flush carries the same rcv_nxt the model ACK
            // would, so a suppressed model ACK stays equivalent.
            // Ticket 9149813262: flushSegment owns the state test, so
            // the flag also covers a draining slot. The attempt runs
            // after reassembly, the FIN count, and the state move.
            if (s.txCount > s.txSent && s.sndWnd > 0 && !fres.closeSocket)
                ackFlush = true;
            if (fres.closeSocket)
            {
                if (s.appClosed)
                {
                    releaseSlot(idx);
                }
                else
                {
                    detachWireConn(idx);
                    s.state = TcpState.CLOSED;
                    clearSlotTimers(idx);
                    markEvent(FD_TCP_BASE + idx);
                }
                return 0;
            }
            if (fres.nextState == TcpState.TIME_WAIT && s.state == TcpState.CLOSING)
            {
                enterTimeWait(idx, nowMs);
                return 0;
            }
        }

        // In-window / reassembled data delivery through per-slot ReassemblyBuf.
        immutable uint rcvBeforeRaw = s.rcvNxt.raw; // pre-segment rcv_nxt
        if (data.length > 0 && (s.state == TcpState.ESTABLISHED
                || s.state == TcpState.SYN_RECEIVED
                || s.state == TcpState.FIN_WAIT_1 || s.state == TcpState.FIN_WAIT_2))
        {
            ReassemblyBuf* rb = tcp_.reassemblyFor(cast(uint) idx);
            if (rb !is null)
            {
                if (s.rxShutdown)
                {
                    DiscardSink sink;
                    rb.insert(SeqForeign(th.seqNum()), data,
                            cast(uint) s.rxRing.length, &sink.put);
                }
                else
                {
                    immutable size_t free = s.rxRing.length > s.rxCount
                        ? s.rxRing.length - s.rxCount : 0;
                    RxRingSink sink;
                    sink.slot = &tslots[idx];
                    rb.insert(SeqForeign(th.seqNum()), data, cast(uint) free, &sink.put);
                }
                s.rcvNxt = rb.rcvNxt;
            }
        }

        if (fres.finReassembled)
        {
            // Ticket 9149813262: the FIN consumes one number right
            // after the data. ReassemblyBuf.insert already moved
            // rcv_nxt over the payload; the +1 covers the FIN octet
            // in both cases.
            s.rcvNxt = s.rcvNxt.add(1);
            ReassemblyBuf* rb = tcp_.reassemblyFor(cast(uint) idx);
            if (rb !is null)
                rb.rcvNxt = s.rcvNxt;
            s.eofSeen = true;
        }

        s.state = fres.nextState;
        if (fres.nextState == TcpState.FIN_WAIT_2)
            armFinWait2(*s, idx, nowMs);

        // Ticket 9149813262: the deferred ACK flush. It runs after the
        // inbound bookkeeping, so the frame carries the post-segment
        // rcv_nxt and no payload or FIN is dropped. The flush frame
        // replaces the model ACK: one frame per input frame still
        // holds.
        if (ackFlush)
        {
            size_t flenAck;
            bool ackBusy;
            immutable bool flushed = flushSegment(idx, nowMs, txFrameBuf, flenAck, ackBusy);
            if (flushed || flenAck > 0)
            {
                if (fres.nextState == TcpState.TIME_WAIT)
                    enterTimeWait(idx, nowMs);
                return flenAck;
            }
        }
        size_t flen = 0;
        if (fres.hasSegmentOut)
        {
            // RFC 1122 delayed ACK (ticket 85f7fd8cdb): on in-order
            // ESTABLISHED data that does not answer to an immediate ACK,
            // hold the acknowledgement. It rides the ack field of the
            // next emitted frame, usually the prompt application send.
            immutable bool hasSynOrFin = th.isSyn() || th.isFin();
            immutable bool isOutOfOrder = data.length > 0 && th.seqNum() != rcvBeforeRaw;
            immutable bool defer = data.length > 0 && s.state == TcpState.ESTABLISHED
                && !shouldAckImmediately(hasSynOrFin, isOutOfOrder, s.delackSegs + 1, ackPolicy_);
            if (defer)
            {
                s.pendingAck = true;
                if (s.delackSegs < ubyte.max)
                    s.delackSegs += 1;
                s.tt_delack.arm(nowMs + ackPolicy_.delackTimeoutMs);
                noteDeadline(nowMs + ackPolicy_.delackTimeoutMs);
                syncTimerBit(idx);
                flen = 0;
            }
            else
                sendSlotSegment(*s, TCP_ACK, s.sndNxt.raw, s.rcvNxt.raw,
                        false, null, nowMs, txFrameBuf, flen);
        }
        if (fres.nextState == TcpState.TIME_WAIT)
            enterTimeWait(idx, nowMs);
        return flen;
    }

    /// TCP half of ingest: verify checksum/options, apply deliver_in_4 drops,
    /// match 4-tuple/TIME_WAIT/listener, and dispatch via flat CTFE rules.
    private size_t handleTcp(const ref Ipv4DispatchResult dres, ulong nowMs, ubyte[] txFrameBuf)
    {
        const(ubyte)[] segBytes = dres.payload;
        if (segBytes.length < TCP_HLEN_MIN)
            return 0;
        // Ticket f68a61f8b4: the device already validated a DATA_VALID
        // frame, so the software pseudo-header verify is redundant.
        if (!dres.hwCsumValid && transportChecksum(dres.ipHdr.srcAddr,
                dres.ipHdr.dstAddr, 6, segBytes) != 0)
            return 0;
        PacketSlice ps = PacketSlice(segBytes);
        TcpHeader th;
        if (!parseTcpHeader(ps, th) || !th.isValid())
            return 0;
        immutable size_t hlen = th.headerLength();
        if (hlen > segBytes.length)
            return 0;
        const(ubyte)[] data = segBytes[hlen .. $];

        // Broadcast/multicast silence (ticket 2aa4de0971), deliver_in_4 drop,
        // and SYN+FIN discard (ticket ae42848824) before socket lookup.
        if (dres.ipHdr.dstAddr != stack_.config.localIp)
            return 0;

        RcvOptions ro;
        if (hlen > TCP_HLEN_MIN)
            parseOptions(segBytes[TCP_HLEN_MIN .. hlen], ro);

        FlatSegmentIn fseg = makeFlatSegIn(dres.ipHdr, th, ro, data);
        FlatSocketState dropFs = flatInitSocketState(TargetArch.bsd, 1);
        dropFs.hasLocalIf = true;
        dropFs.localIfIp = readU32BE(stack_.config.localIp);
        dropFs.localNetmask = readU32BE(stack_.config.netmask);
        dropFs.nowTicks = nowMs;
        immutable FlatTransitionResult dropRes = modelDeliverDrop(dropFs, fseg);
        if (dropRes.matched && dropRes.dropSegment)
            return 0;

        if (th.isSyn() && th.isFin())
            return 0;

        int midx = tcpMatchSlot(dres.ipHdr.srcAddr, th.srcPort(),
                dres.ipHdr.dstAddr, th.dstPort());
        if (midx >= 0)
            return tcpSlotEvent(midx, false, dres.ipHdr, th, ro, data, nowMs, txFrameBuf);

        int twIdx = timeWaitMatch(dres.ipHdr.srcAddr, th.srcPort(),
                dres.ipHdr.dstAddr, th.dstPort());
        if (twIdx >= 0)
        {
            TimeWaitEntry* tw = &timeWaits[twIdx];
            bool twExpired = false;
            if (modelTick2Msl(tw.expireMs, nowMs, twExpired) && twExpired)
            {
                twRemove(twIdx);
            }
            else
            {
                FlatSocketState twFs = flatInitSocketState(TargetArch.bsd, 1);
                twFs.st = TcpState.TIME_WAIT;
                ubyte[4] twLip = isWildcardIp(tw.localIp) ? dres.ipHdr.dstAddr : tw.localIp;
                twFs.hasLocalIp = true;
                twFs.localIp = readU32BE(twLip);
                twFs.hasLocalPort = true;
                twFs.localPort = tw.localPort;
                twFs.hasPeerIp = true;
                twFs.peerIp = readU32BE(tw.peerIp);
                twFs.hasPeerPort = true;
                twFs.peerPort = tw.peerPort;
                twFs.hasLocalIf = true;
                twFs.localIfIp = readU32BE(stack_.config.localIp);
                twFs.cb.snd_una = SeqLocal(tw.sndNxt);
                twFs.cb.snd_nxt = SeqLocal(tw.sndNxt);
                twFs.cb.snd_max = SeqLocal(tw.sndNxt);
                twFs.cb.rcv_nxt = SeqForeign(tw.rcvNxt);
                twFs.cb.tt_2msl.arm(tw.expireMs);
                twFs.nowTicks = nowMs;
                twFs.pawsWindowTicks = TCPTV_PAWS_MS;
                twFs.immediateAck = true;
                if (tw.tsRecentOpen)
                {
                    twFs.cb.ts_recent.open(tw.tsRecent);
                    twFs.tsRecentAgeStart = tw.tsRecentOpenedAt;
                }

                // RFC 1122 SYN reuse via flat deliver_in_1 in TIME_WAIT.
                if (th.isSyn() && !th.isAck())
                {
                    int lidx = tcpMatchListener(dres.ipHdr.dstAddr, th.dstPort());
                    if (lidx >= 0)
                    {
                        FlatSocketState dummyOut;
                        FlatSegmentOut unusedSeg;
                        immutable FlatTransitionResult reuseRes = modelDeliverIn1(twFs,
                                fseg, dummyOut, unusedSeg);
                        if (reuseRes.matched && reuseRes.timeWaitReuse)
                        {
                            twRemove(twIdx);
                            return tcpSlotEvent(lidx, true, dres.ipHdr, th, ro,
                                    data, nowMs, txFrameBuf);
                        }
                    }
                }
                if (th.isRst())
                    return 0; // RFC 1337: ignore RST in TIME_WAIT

                FlatSegmentOut twOut;
                immutable FlatTransitionResult twRes = modelDeliverSegment(twFs, fseg, twOut);
                if (!twRes.matched || twRes.pawsDropped)
                    return 0;
                if (twFs.cb.ts_recent.open_)
                {
                    tw.tsRecent = cast(uint) twFs.cb.ts_recent.openedAt;
                    tw.tsRecentOpen = true;
                    tw.tsRecentOpenedAt = twFs.tsRecentAgeStart;
                }
                if (twRes.hasSegmentOut)
                {
                    size_t flen;
                    buildTcpSegment(twLip, tw.peerIp, tw.localPort, tw.peerPort,
                            twOut.seq, twOut.ack, twOut.flags, twOut.win,
                            false, null, 0, nowMs, txFrameBuf, flen);
                    tw.expireMs = nowMs + TCPTV_2MSL_TICKS;
                    twUnlink(twIdx);
                    twLinkTail(twIdx);
                    return flen;
                }
                return 0;
            }
        }

        int lidx = tcpMatchListener(dres.ipHdr.dstAddr, th.dstPort());
        if (lidx >= 0)
            return tcpSlotEvent(lidx, true, dres.ipHdr, th, ro, data, nowMs, txFrameBuf);

        // No socket matched: never answer a RST (RFC 793).
        if (th.isRst())
            return 0;
        uint rstSeq, rstAck;
        ubyte rstFlags;
        rstAnswerFields(th, data, rstSeq, rstAck, rstFlags);
        size_t flen;
        ubyte[4] srcIp = dres.ipHdr.dstAddr;
        buildTcpSegment(srcIp, dres.ipHdr.srcAddr, th.dstPort(), th.srcPort(),
                rstSeq, rstAck, rstFlags, 0, false, null, 0, nowMs, txFrameBuf, flen);
        return flen;
    }

    private size_t handleTcpV6(const ref Ipv6DispatchResult d6, ulong nowMs, ubyte[] txFrameBuf)
    {
        if (stack6_ is null)
            return 0;
        const(ubyte)[] segBytes = d6.payload;
        if (segBytes.length < TCP_HLEN_MIN)
            return 0;
        if (!d6.hwCsumValid && ipv6TransportChecksum(d6.ipHdr.srcAddr,
                d6.ipHdr.dstAddr, IPPROTO_TCP, segBytes) != 0)
            return 0;
        PacketSlice ps = PacketSlice(segBytes);
        TcpHeader th;
        if (!parseTcpHeader(ps, th) || !th.isValid())
            return 0;
        immutable size_t hlen = th.headerLength();
        if (hlen > segBytes.length)
            return 0;
        const(ubyte)[] data = segBytes[hlen .. $];

        if (!stack6_.addrs.isLocalUnicast(d6.ipHdr.dstAddr))
            return 0;
        if (th.isSyn() && th.isFin())
            return 0;

        RcvOptions ro;
        if (hlen > TCP_HLEN_MIN)
            parseOptions(segBytes[TCP_HLEN_MIN .. hlen], ro);

        Ipv4Header fakeIp4;
        fakeIp4.srcAddr = d6.ipHdr.srcAddr[12 .. 16];
        if (fakeIp4.srcAddr == stack_.config.localIp || isWildcardIp(fakeIp4.srcAddr))
            fakeIp4.srcAddr = [192, 0, 2, 1];
        fakeIp4.dstAddr = stack_.config.localIp;

        int midx = tcpMatchSlotV6(d6.ipHdr.srcAddr, th.srcPort(), d6.ipHdr.dstAddr, th.dstPort());
        if (midx >= 0)
            return tcpSlotEvent(midx, false, fakeIp4, th, ro, data, nowMs,
                    txFrameBuf, true, d6.ipHdr.dstAddr, d6.ipHdr.srcAddr);

        int twIdx = timeWaitMatchV6(d6.ipHdr.srcAddr, th.srcPort(),
                d6.ipHdr.dstAddr, th.dstPort());
        if (twIdx >= 0)
        {
            TimeWaitEntry* tw = &timeWaits[twIdx];
            bool twExpired = false;
            if (modelTick2Msl(tw.expireMs, nowMs, twExpired) && twExpired)
            {
                twRemove(twIdx);
            }
            else
            {
                FlatSegmentIn fseg = makeFlatSegIn(fakeIp4, th, ro, data);
                FlatSocketState twFs = flatInitSocketState(TargetArch.bsd, 1);
                twFs.st = TcpState.TIME_WAIT;
                ubyte[16] twLip6 = isZeroIp6(tw.localIp6) ? d6.ipHdr.dstAddr : tw.localIp6;
                twFs.hasLocalIp = true;
                twFs.localIp = readU32BE(fakeIp4.dstAddr);
                twFs.hasLocalPort = true;
                twFs.localPort = tw.localPort;
                twFs.hasPeerIp = true;
                twFs.peerIp = readU32BE(fakeIp4.srcAddr);
                twFs.hasPeerPort = true;
                twFs.peerPort = tw.peerPort;
                twFs.hasLocalIf = true;
                twFs.localIfIp = readU32BE(stack_.config.localIp);
                twFs.cb.snd_una = SeqLocal(tw.sndNxt);
                twFs.cb.snd_nxt = SeqLocal(tw.sndNxt);
                twFs.cb.snd_max = SeqLocal(tw.sndNxt);
                twFs.cb.rcv_nxt = SeqForeign(tw.rcvNxt);
                twFs.cb.tt_2msl.arm(tw.expireMs);
                twFs.nowTicks = nowMs;
                twFs.pawsWindowTicks = TCPTV_PAWS_MS;
                twFs.immediateAck = true;
                if (tw.tsRecentOpen)
                {
                    twFs.cb.ts_recent.open(tw.tsRecent);
                    twFs.tsRecentAgeStart = tw.tsRecentOpenedAt;
                }

                // RFC 1122 SYN reuse via flat deliver_in_1 in TIME_WAIT.
                if (th.isSyn() && !th.isAck())
                {
                    int lidx = tcpMatchListenerV6(d6.ipHdr.dstAddr, th.dstPort());
                    if (lidx >= 0)
                    {
                        FlatSocketState dummyOut;
                        FlatSegmentOut unusedSeg;
                        immutable FlatTransitionResult reuseRes = modelDeliverIn1(twFs,
                                fseg, dummyOut, unusedSeg);
                        if (reuseRes.matched && reuseRes.timeWaitReuse)
                        {
                            twRemove(twIdx);
                            return tcpSlotEvent(lidx, true, fakeIp4, th, ro, data, nowMs,
                                    txFrameBuf, true, d6.ipHdr.dstAddr, d6.ipHdr.srcAddr);
                        }
                    }
                }
                if (th.isRst())
                    return 0; // RFC 1337: ignore RST in TIME_WAIT

                FlatSegmentOut twOut;
                immutable FlatTransitionResult twRes = modelDeliverSegment(twFs, fseg, twOut);
                if (!twRes.matched || twRes.pawsDropped)
                    return 0;
                if (twFs.cb.ts_recent.open_)
                {
                    tw.tsRecent = cast(uint) twFs.cb.ts_recent.openedAt;
                    tw.tsRecentOpen = true;
                    tw.tsRecentOpenedAt = twFs.tsRecentAgeStart;
                }
                if (twRes.hasSegmentOut)
                {
                    size_t flen;
                    buildTcpSegmentV6(twLip6, tw.peerIp6, tw.localPort, tw.peerPort,
                            twOut.seq, twOut.ack, twOut.flags, twOut.win,
                            false, null, nowMs, txFrameBuf, flen);
                    tw.expireMs = nowMs + TCPTV_2MSL_TICKS;
                    twUnlink(twIdx);
                    twLinkTail(twIdx);
                    return flen;
                }
                return 0;
            }
        }

        int lidx = tcpMatchListenerV6(d6.ipHdr.dstAddr, th.dstPort());
        if (lidx >= 0)
            return tcpSlotEvent(lidx, true, fakeIp4, th, ro, data, nowMs,
                    txFrameBuf, true, d6.ipHdr.dstAddr, d6.ipHdr.srcAddr);

        if (th.isRst())
            return 0;
        uint rstSeq, rstAck;
        ubyte rstFlags;
        rstAnswerFields(th, data, rstSeq, rstAck, rstFlags);
        size_t flen;
        buildTcpSegmentV6(d6.ipHdr.dstAddr, d6.ipHdr.srcAddr, th.dstPort(),
                th.srcPort(), rstSeq, rstAck, rstFlags, 0, false, null, nowMs, txFrameBuf, flen);
        return flen;
    }
}

/// Default SocketTable profile for tests and stack-allocated callers.
alias SocketTable = SocketTableT!TestLimits;

/// Type-erased glue operations over any SocketTableT!L instance.
struct PosixGlueOps
{
@nogc nothrow:
    int function(void* ctx, SocketType kind) @trusted socketFn;
    SocketError function(void* ctx, int fd, const ref ubyte[4] ip, ushort port) @trusted bindFn;
    SocketError function(void* ctx, int fd, int backlog) @trusted listenFn;
    SocketError function(void* ctx, int fd, out int newFd, out ubyte[4] peerIp, out ushort peerPort) @trusted acceptFn;
    SocketError function(void* ctx, int fd, const ref ubyte[4] ip, ushort port,
            ulong nowMs, ubyte[] txFrameBuf, out size_t txLen) @trusted connectFn;
    SocketError function(void* ctx, int fd, const ref ubyte[4] ip, ushort port,
            const(ubyte)[] data, ulong nowMs, ubyte[] txFrameBuf, out size_t written,
            out size_t txLen) @trusted sendToFn;
    SocketError function(void* ctx, int fd, ubyte[] buf, out size_t n,
            out ubyte[4] srcIp, out ushort srcPort) @trusted recvFromFn;
    bool function(void* ctx, int fd) @trusted atEofFn;
    SocketError function(void* ctx, int fd, ulong nowMs, ubyte[] txFrameBuf, out size_t txLen) @trusted closeFn;
    bool function(void* ctx, int fd, out ubyte[4] localIp, out ushort localPort) @trusted localOfFn;
    bool function(void* ctx, int fd, out ubyte[4] peerIp, out ushort peerPort) @trusted peerOfFn;
    bool function(void* ctx, int fd) @trusted isOpenFn;
    SocketError function(void* ctx, int fd) @trusted softErrorFn;
    SocketError function(void* ctx, int fd) @trusted takeSoftErrorFn;
    SocketError function(void* ctx, int fd) @trusted shutdownReadFn;
    SocketError function(void* ctx, int fd, ulong nowMs, ubyte[] txFrameBuf, out size_t txLen) @trusted shutdownWriteFn;
    ubyte function(void* ctx, int fd) @trusted readyFn;
    bool function(void* ctx, int fd, void* handle) @trusted setOsSockHandleFn;
    void* function(void* ctx, int fd) @trusted osSockHandleOfFn;
    TxOffloadMark function(void* ctx) @trusted takeTxOffloadFn;
    void function(void* ctx, TxOffloadMark mark) @trusted restoreTxOffloadFn;
    int function(void* ctx, SocketType kind) @trusted socketV6Fn;
    SocketError function(void* ctx, int fd, const ref ubyte[16] ip6, ushort port) @trusted bindV6Fn;
    SocketError function(void* ctx, int fd, out int newFd, out ubyte[16] peerIp6, out ushort peerPort) @trusted acceptV6Fn;
    bool function(void* ctx, int fd, out ubyte[16] localIp6, out ushort localPort) @trusted localOfV6Fn;
    bool function(void* ctx, int fd, out ubyte[16] peerIp6, out ushort peerPort) @trusted peerOfV6Fn;
    SocketError function(void* ctx, int fd, bool v6Only) @trusted setV6OnlyFn;
    SocketError function(void* ctx, int fd, out bool v6Only) @trusted getV6OnlyFn;
    SocketError function(void* ctx, int fd, const ref ubyte[16] dstIp6,
            ushort dstPort, const(ubyte)[] data, ulong nowMs, ubyte[] txFrameBuf, out size_t txLen) @trusted sendToV6Fn;
    SocketError function(void* ctx, int fd, ubyte[] buf, out size_t nread,
            out ubyte[16] srcIp6, out ushort srcPort) @trusted recvFromV6Fn;
    SocketError function(void* ctx, int fd, int backlog) @trusted setFastOpenFn;
    int function(void* ctx, int fd) @trusted getFastOpenFn;
}

/// Returns the PosixGlueOps table for SocketTableT!L.
immutable(PosixGlueOps)* posixGlueOpsFor(SocketLimits L)() @trusted @nogc nothrow
{
    alias Tbl = SocketTableT!L;
    static immutable PosixGlueOps ops = PosixGlueOps(function int(void* ctx,
            SocketType kind) @trusted { return (cast(Tbl*) ctx).socket(kind); },
            function SocketError(void* ctx, int fd, const ref ubyte[4] ip, ushort port) @trusted {
        return (cast(Tbl*) ctx).bind(fd, ip, port);
    }, function SocketError(void* ctx, int fd, int backlog) @trusted {
        return (cast(Tbl*) ctx).listen(fd, backlog);
    }, function SocketError(void* ctx, int fd, out int newFd, out ubyte[4] peerIp,
            out ushort peerPort) @trusted {
        return (cast(Tbl*) ctx).accept(fd, newFd, peerIp, peerPort);
    }, function SocketError(void* ctx, int fd, const ref ubyte[4] ip, ushort port,
            ulong nowMs, ubyte[] txFrameBuf, out size_t txLen) @trusted {
        return (cast(Tbl*) ctx).connect(fd, ip, port, nowMs, txFrameBuf, txLen);
    }, function SocketError(void* ctx, int fd, const ref ubyte[4] ip, ushort port,
            const(ubyte)[] data, ulong nowMs, ubyte[] txFrameBuf, out size_t written,
            out size_t txLen) @trusted {
        return (cast(Tbl*) ctx).sendTo(fd, ip, port, data, nowMs, txFrameBuf, written, txLen);
    }, function SocketError(void* ctx, int fd, ubyte[] buf, out size_t n,
            out ubyte[4] srcIp, out ushort srcPort) @trusted {
        return (cast(Tbl*) ctx).recvFrom(fd, buf, n, srcIp, srcPort);
    }, function bool(void* ctx, int fd) @trusted {
        return (cast(Tbl*) ctx).atEof(fd);
    }, function SocketError(void* ctx, int fd, ulong nowMs, ubyte[] txFrameBuf,
            out size_t txLen) @trusted {
        return (cast(Tbl*) ctx).close(fd, nowMs, txFrameBuf, txLen);
    }, function bool(void* ctx, int fd, out ubyte[4] localIp, out ushort localPort) @trusted {
        return (cast(Tbl*) ctx).localOf(fd, localIp, localPort);
    }, function bool(void* ctx, int fd, out ubyte[4] peerIp, out ushort peerPort) @trusted {
        return (cast(Tbl*) ctx).peerOf(fd, peerIp, peerPort);
    }, function bool(void* ctx, int fd) @trusted {
        return (cast(Tbl*) ctx).isOpen(fd);
    }, function SocketError(void* ctx, int fd) @trusted {
        return (cast(Tbl*) ctx).softError(fd);
    }, function SocketError(void* ctx, int fd) @trusted {
        return (cast(Tbl*) ctx).takeSoftError(fd);
    }, function SocketError(void* ctx, int fd) @trusted {
        return (cast(Tbl*) ctx).shutdownRead(fd);
    }, function SocketError(void* ctx, int fd, ulong nowMs, ubyte[] txFrameBuf,
            out size_t txLen) @trusted {
        return (cast(Tbl*) ctx).shutdownWrite(fd, nowMs, txFrameBuf, txLen);
    }, function ubyte(void* ctx, int fd) @trusted {
        return (cast(Tbl*) ctx).ready(fd);
    }, function bool(void* ctx, int fd, void* handle) @trusted {
        return (cast(Tbl*) ctx).setOsSockHandle(fd, handle);
    }, function void* (void* ctx, int fd) @trusted {
        return (cast(Tbl*) ctx).osSockHandleOf(fd);
    }, function TxOffloadMark(void* ctx) @trusted {
        return (cast(Tbl*) ctx).takeTxOffload();
    }, function void(void* ctx, TxOffloadMark mark) @trusted {
        (cast(Tbl*) ctx).restoreTxOffload(mark);
    }, function int(void* ctx, SocketType kind) @trusted {
        return (cast(Tbl*) ctx).socketV6(kind);
    }, function SocketError(void* ctx, int fd, const ref ubyte[16] ip6, ushort port) @trusted {
        return (cast(Tbl*) ctx).bindV6(fd, ip6, port);
    }, function SocketError(void* ctx, int fd, out int newFd, out ubyte[16] peerIp6,
            out ushort peerPort) @trusted {
        return (cast(Tbl*) ctx).acceptV6(fd, newFd, peerIp6, peerPort);
    }, function bool(void* ctx, int fd, out ubyte[16] localIp6, out ushort localPort) @trusted {
        return (cast(Tbl*) ctx).localOfV6(fd, localIp6, localPort);
    }, function bool(void* ctx, int fd, out ubyte[16] peerIp6, out ushort peerPort) @trusted {
        return (cast(Tbl*) ctx).peerOfV6(fd, peerIp6, peerPort);
    }, function SocketError(void* ctx, int fd, bool v6Only) @trusted {
        return (cast(Tbl*) ctx).setIpv6V6Only(fd, v6Only);
    }, function SocketError(void* ctx, int fd, out bool v6Only) @trusted {
        return (cast(Tbl*) ctx).getIpv6V6Only(fd, v6Only);
    }, function SocketError(void* ctx, int fd, const ref ubyte[16] dstIp6,
            ushort dstPort, const(ubyte)[] data, ulong nowMs, ubyte[] txFrameBuf, out size_t txLen) @trusted {
        return (cast(Tbl*) ctx).sendToV6(fd, dstIp6, dstPort, data, nowMs, txFrameBuf, txLen);
    }, function SocketError(void* ctx, int fd, ubyte[] buf, out size_t nread,
            out ubyte[16] srcIp6, out ushort srcPort) @trusted {
        return (cast(Tbl*) ctx).recvFromV6(fd, buf, nread, srcIp6, srcPort);
    }, function SocketError(void* ctx, int fd, int backlog) @trusted {
        return (cast(Tbl*) ctx).setFastOpen(fd, backlog);
    }, function int(void* ctx, int fd) @trusted {
        return (cast(Tbl*) ctx).fastOpenBacklog(fd);
    },);
    return &ops;
}

/// Type-erased commit-after-accept sink for SocketTableT!L (ticket
/// c2c1669fc1). The table passes itself as ctx; delivery runs on the
/// table's shard.
private int emitSinkFor(SocketLimits L)(void* ctx, const(ubyte)* data, size_t len) @trusted @nogc nothrow
{
    return emitPosixFrameOnShard(cast(int)(cast(SocketTableT!L*) ctx).shardId(), data, len);
}

// ---------------------------------------------------------------------------
// Tests (the end-to-end loopback suite lives in tests/netkraft/posix_shims.d)
// ---------------------------------------------------------------------------

@("error codes and readiness bits are distinct values")
unittest
{
    assert(SocketError.ok != SocketError.wouldBlock);
    assert(SocketError.wouldBlock != SocketError.closed);
    assert(SocketError.closed != SocketError.connRefused);
    assert(SocketError.connRefused != SocketError.timeout);
    assert(SocketError.timeout != SocketError.invalid);
    assert(SocketError.invalid != SocketError.full);
    assert((READY_READABLE & READY_WRITABLE) == 0);
    assert((READY_READABLE & READY_ERROR) == 0);
    assert((READY_WRITABLE & READY_ERROR) == 0);
}

@("descriptor table: capacity, family bases, close frees the descriptor")
unittest
{
    SocketTable t;
    int[POSIX_MAX_UDP_SOCKETS] ufd;
    foreach (i; 0 .. ufd.length)
    {
        ufd[i] = t.socket(SocketType.dgram);
        assert(ufd[i] == POSIX_FD_UDP_BASE + i);
        assert(t.isOpen(ufd[i]));
    }
    assert(t.socket(SocketType.dgram) == -1); // UDP table full
    int[POSIX_MAX_TCP_SOCKETS] tfd;
    foreach (i; 0 .. tfd.length)
    {
        tfd[i] = t.socket(SocketType.stream);
        assert(tfd[i] == POSIX_FD_TCP_BASE + i);
    }
    assert(t.socket(SocketType.stream) == -1); // TCP table full
    assert(!t.isOpen(t.NDESCRIPTORS));
    assert(t.ready(t.NDESCRIPTORS) == 0);
    assert(t.ready(tfd[0]) == 0); // open, unbound, no readiness

    ubyte[64] dummy;
    size_t txLen;
    assert(t.close(ufd[0], 0, dummy[], txLen) == SocketError.ok);
    assert(t.socket(SocketType.dgram) == ufd[0]); // slot reused
    assert(t.close(tfd[0], 0, dummy[], txLen) == SocketError.ok);
    assert(t.socket(SocketType.stream) == tfd[0]);
    assert(t.close(tfd[0] + 100, 0, dummy[], txLen) == SocketError.invalid);
}

@("calls on unconnected or wrong-kind descriptors report their code")
unittest
{
    SocketTable t;
    int s = t.socket(SocketType.stream);
    assert(s >= 0);
    ubyte[8] buf;
    size_t n;
    size_t txLen;
    ubyte[64] dummy;
    static immutable ubyte[4] ip = [10, 0, 0, 1];
    assert(t.recv(s, buf[], n) == SocketError.closed); // never connected
    assert(t.send(s, buf[], 0, dummy[], n, txLen) == SocketError.invalid);
    assert(t.softError(s) == SocketError.ok);
    TcpState st;
    assert(t.stateOf(s, st) && st == TcpState.CLOSED);
    assert(t.bind(s, ip, 8080) == SocketError.ok);
    assert(t.bind(s, ip, 8081) == SocketError.invalid); // already bound
    assert(t.listen(s, 2) == SocketError.ok);
    assert(t.stateOf(s, st) && st == TcpState.LISTEN);
    // Re-listen updates the backlog and reports success, like Linux:
    // nginx's configure pass calls listen again on its listeners.
    assert(t.listen(s, 511) == SocketError.ok);
    assert(t.stateOf(s, st) && st == TcpState.LISTEN);
    assert(t.recv(s, buf[], n) == SocketError.closed); // listener: not connected
    assert(t.close(s, 0, dummy[], txLen) == SocketError.ok);
}

@("localOf and peerOf report the bound and connected quads")
@trusted unittest
{
    SocketTable t;
    Ipv4Stack stack;
    UdpEndpoint udp;
    TcpEndpoint tcp;
    ubyte[4] lip;
    ubyte[4] pip;
    ushort lport;
    ushort pport;
    ubyte[64] dummy;
    size_t txLen;

    assert(t.link(&stack, &udp, &tcp));

    int u = t.socket(SocketType.dgram);
    static immutable ubyte[4] laddr = [10, 0, 0, 1];
    static immutable ubyte[4] any = [0, 0, 0, 0];
    assert(t.localOf(u, lip, lport) && lip == any && lport == 0); // open, unbound
    assert(t.bind(u, laddr, 7) == SocketError.ok);
    assert(t.localOf(u, lip, lport) && lip == laddr && lport == 7);
    assert(!t.peerOf(u, pip, pport)); // no peer before connect

    static immutable ubyte[4] raddr = [10, 0, 0, 2];
    assert(t.connect(u, raddr, 53, 0, dummy[], txLen) == SocketError.ok);
    assert(t.peerOf(u, pip, pport) && pip == raddr && pport == 53);
    assert(t.localOf(u, lip, lport) && lip == laddr && lport == 7);

    int bad = t.NDESCRIPTORS;
    assert(!t.localOf(bad, lip, lport));
    assert(!t.peerOf(bad, pip, pport));
}

// ---------------------------------------------------------------------------
// Unikraft posix_netsock glue (thin; logic is host-tested below)
// ---------------------------------------------------------------------------

// Negative-errno returns for the C socket driver. Values match the
// newlib/POSIX numbers Unikraft's libc uses. The bridge entry points
// use them, and host tests cover the mappings they feed.
enum : int
{
    E_IO = 5,
    E_BADF = 9,
    E_AGAIN = 11,
    E_NOMEM = 12,
    E_FAULT = 14,
    E_INVAL = 22,
    E_PIPE = 32,
    E_NOBUFS = 105,
    E_NOTSOCK = 88,
    E_MSGSIZE = 90,
    E_NOTSUP = 95,
    E_AFNOSUPPORT = 97,
    E_ADDRINUSE = 98,
    E_CONNABORTED = 103,
    E_CONNRESET = 104,
    E_NOTCONN = 107,
    E_TIMEDOUT = 110,
    E_CONNREFUSED = 111,
    E_INPROGRESS = 115,
}

/// Map a SocketError to the positive errno a posix call reports in
/// errno. SO_ERROR carries this value directly.
int errnoOf(in SocketError e) pure @nogc nothrow
{
    final switch (e)
    {
    case SocketError.ok:
        return 0;
    case SocketError.wouldBlock:
        return E_AGAIN;
    case SocketError.closed:
        return E_NOTCONN;
    case SocketError.connRefused:
        return E_CONNREFUSED;
    case SocketError.timeout:
        return E_TIMEDOUT;
    case SocketError.invalid:
        return E_INVAL;
    case SocketError.full:
        return E_NOBUFS;
    case SocketError.messageTooBig:
        return E_MSGSIZE;
    case SocketError.addrInUse:
        return E_ADDRINUSE;
    case SocketError.connReset:
        return E_CONNRESET;
    }
}

/// Map a SocketError to the errno a posix call returns.
int errOf(in SocketError e) pure @nogc nothrow
{
    return -errnoOf(e);
}

/// Non-blocking connect(2) mapping: an in-progress handshake reports
/// EINPROGRESS, not EAGAIN. Every other result maps like errOf.
int connectErrOf(in SocketError e) pure @nogc nothrow
{
    return e == SocketError.wouldBlock ? -E_INPROGRESS : errOf(e);
}

/// Decode the socket(2) type argument. The low nibble (SOCK_TYPE_MASK)
/// selects the type; SOCK_NONBLOCK (0x800) and SOCK_CLOEXEC (0x80000)
/// ride in the high bits and need no state here: the shim is always
/// non-blocking and never execs. Only SOCK_STREAM (1) and SOCK_DGRAM
/// (2) exist in this table; every other type is rejected.
bool socketTypeOf(int type, out SocketType kind) pure @nogc nothrow
{
    immutable int bits = type & 0xf;
    if (bits == 1)
    {
        kind = SocketType.stream;
        return true;
    }
    if (bits == 2)
    {
        kind = SocketType.dgram;
        return true;
    }
    return false;
}

/// Maximum shards supported by the POSIX bridge.
enum ushort POSIX_MAX_SHARDS = MAX_FLOW_SHARDS;

/// Sink that stages one emitted Ethernet frame onto the netdev.
/// Return 1 when the sink took the frame (staged or sent). Return 0
/// only when the frame did not enter the sink: the bridge then holds
/// its own copy and retries it. A sink must not return 0 for a frame
/// it staged, or the frame goes out twice. NetdevShim.stageAndKick
/// implements this contract. [Ticket 8d296d1753]
alias GlueFlush = int function(const(ubyte)* data, size_t len) @trusted @nogc nothrow;

/// Callback that delivers readiness wake events for one shard descriptor.
alias PosixWakeFn = void function(int shardId, int fd, int evset, int evclr, void* wakeCtx) @trusted @nogc nothrow;

/// Per-shard binding record owned by the POSIX bridge.
/// Cache-line aligned so concurrent shard threads share no cache lines.
align(64) private struct PosixShardBinding
{
    void* ctx;
    const(PosixGlueOps)* ops;
    GlueFlush flush;
    PosixWakeFn wake;
    void* wakeCtx;
    int fdBase;
    int fdEnd;
    ushort shardId;
    bool active;
    // Sized like SocketShardT.txBuf: one full GSO frame (2 x MSS of
    // payload plus the headers) must fit the scratch. [Ticket 322fc89639]
    ubyte[3072] txScratch;
}

// __gshared: process-wide shard table read by the POSIX C driver across threads.
// Each shard slot maps to a disjoint descriptor range and uses its own txScratch.
// Gate: registration-phase ownership. registerPosixShardOps, setPosixShardWake,
// and resetPosixBridge are the only mutators, and callers run them in the
// bring-up phase before any pump or application thread starts. Bridge entries
// only read the table afterwards, so the fields are read-only for thread
// callers. Recorded in the Shared-State-Gate-Map wiki. [Ticket 3089b8760a]
private __gshared PosixShardBinding[POSIX_MAX_SHARDS] shardBindings;
private __gshared ushort registeredShardCount;
private __gshared int registeredFdStride;

// Per-thread shard affinity (ticket 493b573ae0). The old binding was
// one process-wide cell, so with more than one pump the create-routing
// decision could not tell which shard a caller targeted. betterC TLS
// is unproven on this target, so the map keys the calling thread's
// identity directly: the uk_thread pointer on Unikraft, the pthread
// handle on the host platform. A thread claims a slot with a CAS, so
// concurrent binds never share one. Every probe of this table is a
// relaxed atomic load and every slot write is a relaxed store or a
// CAS, so no scan can race a claim [Ticket 3089b8760a]. The shard
// value lands after the claim: a racing reader sees the slot unbound
// or bound, never a mixed pair. A thread that exits without unbinding
// leaves a stale entry, and a recycled thread pointer can inherit it:
// long-lived runtimes should unbind before thread exit.
enum int POSIX_THREAD_BIND_SLOTS = 128;

private __gshared struct ThreadShardEntry
{
    void* threadKey; // null = free slot
    int shardPlusOne; // 0 = unbound, shardId + 1 = bound shard
}

// __gshared: one map for the process, probed by every shard thread.
private __gshared ThreadShardEntry[POSIX_THREAD_BIND_SLOTS] threadShardBindings;

// Round-robin cursor for unbound creates (ticket b121c32b13). Policy:
// an unbound caller's socket is assigned to the (cursor mod active
// count)-th active shard, then the cursor bumps. Round-robin spreads
// one-thread-per-connection clients (JVM pools, thread-per-request
// servers) across all pumps without client changes. Explicit thread
// binding always beats auto-assignment, and auto-assignment never
// binds the caller thread. The cursor is a relaxed atomic word: a
// fetch-add bumps it without a lock. Racing bumps can still repeat
// one shard for two callers, a policy blip, not a safety issue.
// [Ticket 3089b8760a]
private __gshared uint autoBindCursor;

version (Unikraft)
{
    // C wrapper over the uk_thread_current() inline (posix_netsock_abi.c):
    // the inline reads a per-CPU variable, so D cannot call it directly.
    extern (C) void* netkraft_posix_current_thread();

    /// Identity of the calling thread: the uk_thread pointer.
    private void* callingThreadKey() @trusted @nogc nothrow
    {
        return netkraft_posix_current_thread();
    }
}
else
{
    extern (C) ulong pthread_self();

    /// Identity of the calling thread: the pthread handle. Glibc
    /// returns pthread_t as an unsigned long on every supported host.
    private void* callingThreadKey() @trusted @nogc nothrow
    {
        return cast(void*) pthread_self();
    }
}

/// Binds the calling thread exclusively to shardId, or unbinds when shardId < 0.
/// Returns false when shardId names no active shard or the map is full.
/// Two passes: first find and update this thread's entry, then claim a
/// free slot. A one-pass loop would let a thread claim an early slot
/// that a finished thread just freed while its own older entry sits
/// in a later slot, duplicating the binding [Ticket b121c32b13].
/// Gate: lock-free CAS-claimed slots. Scan probes are relaxed atomic
/// loads, so they cannot race with the claim CAS on the same field.
/// [Ticket 3089b8760a]
bool bindThreadToPosixShard(int shardId) @trusted @nogc nothrow
{
    if (shardId >= POSIX_MAX_SHARDS)
        return false;
    if (shardId >= 0 && !shardBindings[shardId].active)
        return false;
    void* key = callingThreadKey();
    if (key is null)
        return shardId < 0; // no thread identity: nothing to bind
    foreach (i; 0 .. POSIX_THREAD_BIND_SLOTS)
    {
        ThreadShardEntry* e = &threadShardBindings[i];
        if (atomicLoad!(MemoryOrder.raw)(e.threadKey) is key)
        {
            if (shardId < 0)
            {
                atomicStore!(MemoryOrder.raw)(e.shardPlusOne, 0);
                cas(&e.threadKey, key, cast(void*) null); // free the slot
            }
            else
                atomicStore!(MemoryOrder.raw)(e.shardPlusOne, shardId + 1);
            return true;
        }
    }
    if (shardId < 0)
        return true; // unbind with no entry: no-op success
    foreach (i; 0 .. POSIX_THREAD_BIND_SLOTS)
    {
        ThreadShardEntry* e = &threadShardBindings[i];
        if (atomicLoad!(MemoryOrder.raw)(e.threadKey) is null
                && cas(&e.threadKey, cast(void*) null, key))
        {
            atomicStore!(MemoryOrder.raw)(e.shardPlusOne, shardId + 1);
            return true;
        }
        // A lost claim means another thread took the slot first: keep
        // probing.
    }
    return false; // map full
}

/// Returns the calling thread's bound shard id, or -1 when unbound.
/// Probes with relaxed atomic loads, matching the CAS-claimed slots
/// of bindThreadToPosixShard. [Ticket 3089b8760a]
int currentThreadPosixShard() @trusted @nogc nothrow
{
    void* key = callingThreadKey();
    if (key is null)
        return -1;
    foreach (i; 0 .. POSIX_THREAD_BIND_SLOTS)
    {
        if (atomicLoad!(MemoryOrder.raw)(threadShardBindings[i].threadKey) is key)
            return atomicLoad!(MemoryOrder.raw)(threadShardBindings[i].shardPlusOne) - 1;
    }
    return -1;
}

private void recomputeBridgeLayout() @trusted @nogc nothrow
{
    ushort count = 0;
    foreach (i; 0 .. POSIX_MAX_SHARDS)
    {
        if (shardBindings[i].active)
            count += 1;
    }
    registeredShardCount = count;
    if (count == 0)
    {
        registeredFdStride = 0;
        return;
    }

    immutable int firstEnd = shardBindings[0].fdEnd;
    if (!shardBindings[0].active || shardBindings[0].fdBase != 0 || firstEnd <= 0)
    {
        registeredFdStride = 0;
        return;
    }
    foreach (i; 0 .. count)
    {
        const PosixShardBinding* b = &shardBindings[i];
        if (!b.active || b.fdBase != cast(int) i * firstEnd || b.fdEnd != cast(int)(i + 1)
                * firstEnd)
        {
            registeredFdStride = 0;
            return;
        }
    }
    registeredFdStride = firstEnd;
}

/// Clears all registered POSIX shard bindings.
void resetPosixBridge() @trusted @nogc nothrow
{
    foreach (i; 0 .. POSIX_MAX_SHARDS)
    {
        shardBindings[i].ctx = null;
        shardBindings[i].ops = null;
        shardBindings[i].flush = null;
        shardBindings[i].wake = null;
        shardBindings[i].wakeCtx = null;
        shardBindings[i].fdBase = 0;
        shardBindings[i].fdEnd = 0;
        shardBindings[i].shardId = 0;
        shardBindings[i].active = false;
        shardTxHoldLen[i] = 0;
        shardTxHoldMark[i] = TxOffloadMark.init;
        shardTxHoldSink[i] = null;
    }
    registeredShardCount = 0;
    registeredFdStride = 0;
    atomicStore!(MemoryOrder.raw)(autoBindCursor, 0u);
    // Relaxed stores: every access to the thread-bind table is atomic,
    // so a reset cannot tear against a live probe. [Ticket 3089b8760a]
    foreach (i; 0 .. POSIX_THREAD_BIND_SLOTS)
    {
        atomicStore!(MemoryOrder.raw)(threadShardBindings[i].shardPlusOne, 0);
        atomicStore!(MemoryOrder.raw)(threadShardBindings[i].threadKey, null);
    }
}

/// Registers type-erased operations for shardId over descriptor range [fdBase, fdEnd).
bool registerPosixShardOps(ushort shardId, void* ctx, const(PosixGlueOps)* ops,
        int fdBase, int fdEnd, GlueFlush flush = null, PosixWakeFn wake = null, void* wakeCtx = null) @trusted @nogc nothrow
{
    if (shardId >= POSIX_MAX_SHARDS || ctx is null || ops is null || fdBase < 0 || fdEnd <= fdBase)
        return false;
    foreach (i; 0 .. POSIX_MAX_SHARDS)
    {
        if (i == shardId || !shardBindings[i].active)
            continue;
        if (fdBase < shardBindings[i].fdEnd && shardBindings[i].fdBase < fdEnd)
            return false;
    }
    PosixShardBinding* b = &shardBindings[shardId];
    b.ctx = ctx;
    b.ops = ops;
    b.flush = flush;
    b.wake = wake;
    b.wakeCtx = wakeCtx;
    b.fdBase = fdBase;
    b.fdEnd = fdEnd;
    b.shardId = shardId;
    b.active = true;
    shardTxHoldLen[shardId] = 0;
    shardTxHoldMark[shardId] = TxOffloadMark.init;
    shardTxHoldSink[shardId] = null;
    recomputeBridgeLayout();
    return true;
}

/// Registers a parameterized SocketTableT!L instance on shardId.
/// Passing a null table clears the binding for shardId. sinkGso
/// declares that flush stages GSO-marked frames on this shard; the
/// table merges only when it is set (ticket b6e694596f).
bool registerPosixShard(SocketLimits L)(ushort shardId, SocketTableT!L* table,
        GlueFlush flush = null, PosixWakeFn wake = null, void* wakeCtx = null, bool sinkGso = false) @trusted
{
    if (shardId >= POSIX_MAX_SHARDS)
        return false;
    if (table is null)
    {
        PosixShardBinding* b = &shardBindings[shardId];
        b.ctx = null;
        b.ops = null;
        b.flush = null;
        b.wake = null;
        b.wakeCtx = null;
        b.fdBase = 0;
        b.fdEnd = 0;
        b.shardId = 0;
        b.active = false;
        shardTxHoldLen[shardId] = 0;
        shardTxHoldMark[shardId] = TxOffloadMark.init;
        shardTxHoldSink[shardId] = null;
        recomputeBridgeLayout();
        return true;
    }
    PosixWakeFn effWake = wake;
    version (Unikraft)
    {
        if (effWake is null)
            effWake = &ukDefaultWake;
    }
    // Install the commit-after-accept sink when the shard has a frame
    // sink wired (ticket c2c1669fc1). A shard with flush null keeps
    // the buffer-return contract: its pump emits frames itself. This
    // runs in the registration phase, before pump or app threads.
    table.setEmitSink(flush is null ? null : &emitSinkFor!L, sinkGso);
    return registerPosixShardOps(shardId, cast(void*) table, posixGlueOpsFor!L(),
            table.descriptorBase(), table.descriptorEnd(), flush, effWake, wakeCtx);
}

/// Updates the wake callback and context for an active shard binding.
bool setPosixShardWake(ushort shardId, PosixWakeFn wake, void* wakeCtx = null) @trusted @nogc nothrow
{
    if (shardId >= POSIX_MAX_SHARDS || !shardBindings[shardId].active)
        return false;
    shardBindings[shardId].wake = wake;
    shardBindings[shardId].wakeCtx = wakeCtx;
    return true;
}

/// Returns the number of currently registered shards.
int posixShardCount() @trusted @nogc nothrow
{
    return cast(int) registeredShardCount;
}

/// Resolves the shard index that owns descriptor fd, or -1 if unmapped.
int posixShardForFd(int fd) @trusted @nogc nothrow
{
    if (fd < 0 || registeredShardCount == 0)
        return -1;
    if (registeredFdStride > 0)
    {
        immutable int q = fd / registeredFdStride;
        if (q >= 0 && q < POSIX_MAX_SHARDS && shardBindings[q].active
                && fd >= shardBindings[q].fdBase && fd < shardBindings[q].fdEnd)
            return q;
    }
    foreach (i; 0 .. POSIX_MAX_SHARDS)
    {
        const PosixShardBinding* b = &shardBindings[i];
        if (b.active && fd >= b.fdBase && fd < b.fdEnd)
            return cast(int) i;
    }
    return -1;
}

private PosixShardBinding* bindingForFd(int fd) @trusted @nogc nothrow
{
    immutable int sid = posixShardForFd(fd);
    if (sid < 0)
        return null;
    immutable int bound = currentThreadPosixShard();
    if (bound >= 0 && sid != bound)
        return null;
    PosixShardBinding* b = &shardBindings[sid];
    if (!b.active || b.ctx is null || b.ops is null)
        return null;
    return b;
}

/// Routes a wake event for fd to the wake callback on its owning shard.
bool routePosixWake(int fd, int evset, int evclr) @trusted @nogc nothrow
{
    immutable int sid = posixShardForFd(fd);
    if (sid < 0)
        return false;
    immutable int bound = currentThreadPosixShard();
    if (bound >= 0 && sid != bound)
        return false;
    return routePosixWakeOnShard(sid, fd, evset, evclr);
}

/// Routes a wake event on shardId after verifying shardId owns fd.
bool routePosixWakeOnShard(int shardId, int fd, int evset, int evclr) @trusted @nogc nothrow
{
    if (shardId < 0 || shardId >= POSIX_MAX_SHARDS || fd < 0)
        return false;
    PosixShardBinding* b = &shardBindings[shardId];
    if (!b.active || fd < b.fdBase || fd >= b.fdEnd || b.wake is null)
        return false;
    b.wake(shardId, fd, evset, evclr, b.wakeCtx);
    return true;
}

/// Registers a single SocketTableT!L instance on shard 0 for the C driver.
/// sinkGso declares that flush stages GSO-marked frames (ticket
/// b6e694596f); the default false keeps the table on plain segments.
void registerPosixTable(SocketLimits L)(SocketTableT!L* table, GlueFlush flush, bool sinkGso = false) @trusted
{
    resetPosixBridge();
    if (table is null)
        return;
    registerPosixShard!L(0, table, flush, null, null, sinkGso);
}

// TX hold for the bridge emit path (ticket 4320fdb3f7). A frame the
// sink cannot take stays here for the next push instead of getting
// dropped. SocketShardT applies the same hold-and-retry rule to a
// saturated queue (stageTxOrHold, retryHeldTx). One slot per shard
// keeps the wire order: the held frame goes first, and the stack
// retransmits any newer byte the sink refused. Each slot is the size
// of txScratch, so any frame the table emits fits it.
// Gate: single-owner slots. Slot sid is touched only by callers
// running that shard's bridge path, so cross-shard threads never
// share one. resetPosixBridge and registerPosixShardOps clear slots
// in the registration phase before threads start. [Ticket 3089b8760a]
private __gshared ubyte[PosixShardBinding.txScratch.length][POSIX_MAX_SHARDS] shardTxHold;
private __gshared size_t[POSIX_MAX_SHARDS] shardTxHoldLen;
private __gshared TxOffloadMark[POSIX_MAX_SHARDS] shardTxHoldMark;
private __gshared GlueFlush[POSIX_MAX_SHARDS] shardTxHoldSink;

/// Hands the held frame of this shard to its sink before any new work.
/// Returns true when the shard holds nothing anymore. A hold whose sink
/// is gone is dropped: that binding no longer owns the frame.
private bool retryShardTxHold(PosixShardBinding* b) @trusted @nogc nothrow
{
    immutable size_t sid = b.shardId;
    if (shardTxHoldLen[sid] == 0)
        return true;
    immutable GlueFlush holdSink = shardTxHoldSink[sid];
    if (b.flush is null || holdSink !is b.flush)
    {
        shardTxHoldLen[sid] = 0;
        shardTxHoldMark[sid] = TxOffloadMark.init;
        shardTxHoldSink[sid] = null;
        return true;
    }
    if (b.ops !is null && b.ops.restoreTxOffloadFn !is null)
        b.ops.restoreTxOffloadFn(b.ctx, shardTxHoldMark[sid]);
    immutable int rc = b.flush(shardTxHold[sid].ptr, shardTxHoldLen[sid]);
    if (rc <= 0)
    {
        if (b.ops !is null && b.ops.takeTxOffloadFn !is null)
            b.ops.takeTxOffloadFn(b.ctx);
        return false; // still saturated
    }
    shardTxHoldLen[sid] = 0;
    shardTxHoldMark[sid] = TxOffloadMark.init;
    shardTxHoldSink[sid] = null;
    return true;
}

/// Emits the frame in data through this shard's sink. Reports 1 when
/// the frame entered the sink: staged at the device, or held in the
/// shard hold slot for the next push. Reports 0 when the sink is
/// busy: the held frame keeps its place, the offload marks go back to
/// the table, and the frame stays untouched so the caller can keep
/// its sequence space where it was. A busy hold never drops a frame
/// it refused (ticket c2c1669fc1). A sink that reports saturation
/// (return 0) holds the frame and its offload mark for retry.
/// [Ticket 4320fdb3f7, 8d296d1753]
private int emitShardFrame(PosixShardBinding* b, const(ubyte)* data, size_t txLen) @trusted @nogc nothrow
{
    if (b is null || b.shardId >= POSIX_MAX_SHARDS)
        return 0;
    immutable TxOffloadMark freshMark = (txLen > 0 && b.ops !is null
            && b.ops.takeTxOffloadFn !is null) ? b.ops.takeTxOffloadFn(b.ctx) : TxOffloadMark.init;
    if (!retryShardTxHold(b))
    {
        // Busy: hand the mark back so a later rebuild of this frame
        // carries the same offload state. [Ticket c2c1669fc1]
        if (txLen > 0 && b.ops !is null && b.ops.restoreTxOffloadFn !is null)
            b.ops.restoreTxOffloadFn(b.ctx, freshMark);
        return 0; // the older frame keeps its place on the wire
    }
    if (txLen == 0 || b.flush is null)
        return 1; // nothing to emit, or the guest pump emits frames itself
    immutable size_t sid = b.shardId;
    if (b.ops !is null && b.ops.restoreTxOffloadFn !is null)
        b.ops.restoreTxOffloadFn(b.ctx, freshMark);
    immutable int rc = b.flush(data, txLen);
    if (rc <= 0)
    {
        if (b.ops !is null && b.ops.takeTxOffloadFn !is null)
            b.ops.takeTxOffloadFn(b.ctx);
        if (txLen > shardTxHold[sid].length)
            return 0; // too big to hold: refused, caller defers
        // The sink is full: keep the frame and offload mark for retry.
        shardTxHold[sid][0 .. txLen] = data[0 .. txLen];
        shardTxHoldLen[sid] = txLen;
        shardTxHoldMark[sid] = freshMark;
        shardTxHoldSink[sid] = b.flush;
    }
    return 1;
}

/// Emits the frame the table left in this shard's scratch buffer.
/// UDP frames and bridge entries without a TCP commit ride this
/// path; a refused frame keeps the pre-existing hold and drop rule
/// for datagrams. TCP data frames go through emitSinkFor!L, the
/// commit-after-accept sink of the table itself.
/// [Ticket 4320fdb3f7, 8d296d1753, c2c1669fc1]
private void pushShard(PosixShardBinding* b, size_t txLen) @trusted @nogc nothrow
{
    emitShardFrame(b, b.txScratch.ptr, txLen);
}

/// Commit-after-accept sink for the shard that owns a table (ticket
/// c2c1669fc1). The table calls this for every built TCP segment
/// before it reports the segment sent. Delivery runs the same
/// hold-first sequence as a bridge push, so the wire order does not
/// change. Returns 1 when the frame was staged or held, 0 when the
/// sink is busy.
int emitPosixFrameOnShard(int shardId, const(ubyte)* data, size_t len) @trusted @nogc nothrow
{
    if (shardId < 0 || shardId >= POSIX_MAX_SHARDS)
        return 0;
    PosixShardBinding* b = &shardBindings[shardId];
    if (!b.active || b.ctx is null || b.ops is null || b.flush is null)
        return 0; // no wired sink: report busy, the caller defers
    return emitShardFrame(b, data, len);
}

/// Reports true when shardId holds a deferred TX frame. [Ticket 8d296d1753]
bool hasPosixTxHold(ushort shardId = 0) @trusted @nogc nothrow
{
    return shardId < POSIX_MAX_SHARDS && shardTxHoldLen[shardId] != 0;
}

/// Retries any deferred bridge TX frame on shardId after the device
/// ring drains. Returns true when nothing stays held. [Ticket 8d296d1753]
bool flushPosixTxHold(ushort shardId = 0) @trusted @nogc nothrow
{
    if (shardId >= POSIX_MAX_SHARDS || !shardBindings[shardId].active)
        return true;
    return retryShardTxHold(&shardBindings[shardId]);
}

private ubyte[4] fromPtr(const(ubyte)* p) @trusted @nogc nothrow
{
    ubyte[4] a;
    foreach (i, ref b; a)
        b = p[i];
    return a;
}

private void toPtr(ubyte* dst, const ref ubyte[4] src) @trusted @nogc nothrow
{
    foreach (i; 0 .. 4)
        dst[i] = src[i];
}

/// Creates a socket descriptor on shardId through the registered bridge.
int bridgeCreateOnShard(int shardId, int type) @trusted @nogc nothrow
{
    if (registeredShardCount == 0 || shardId < 0 || shardId >= POSIX_MAX_SHARDS)
        return -E_AFNOSUPPORT;
    PosixShardBinding* b = &shardBindings[shardId];
    if (!b.active || b.ctx is null || b.ops is null)
        return -E_AFNOSUPPORT;
    SocketType kind;
    if (!socketTypeOf(type, kind))
        return -E_NOTSUP;
    int fd = b.ops.socketFn(b.ctx, kind);
    return fd < 0 ? -E_NOBUFS : fd;
}

/// Creates an AF_INET6 dual-stack socket descriptor on shardId through the registered bridge.
int bridgeCreate6OnShard(int shardId, int type) @trusted @nogc nothrow
{
    if (registeredShardCount == 0 || shardId < 0 || shardId >= POSIX_MAX_SHARDS)
        return -E_AFNOSUPPORT;
    PosixShardBinding* b = &shardBindings[shardId];
    if (!b.active || b.ctx is null || b.ops is null)
        return -E_AFNOSUPPORT;
    SocketType kind;
    if (!socketTypeOf(type, kind))
        return -E_NOTSUP;
    int fd = b.ops.socketV6Fn(b.ctx, kind);
    return fd < 0 ? -E_NOBUFS : fd;
}

/// Creates an AF_INET6 dual-stack socket descriptor for the calling thread.
int bridgeCreate6(int type) @trusted @nogc nothrow
{
    if (registeredShardCount == 0)
        return -E_AFNOSUPPORT;
    SocketType kind;
    if (!socketTypeOf(type, kind))
        return -E_NOTSUP;
    immutable int bound = currentThreadPosixShard();
    if (bound >= 0)
        return bridgeCreate6OnShard(bound, type);
    if (registeredShardCount == 1)
    {
        foreach (i; 0 .. POSIX_MAX_SHARDS)
        {
            if (shardBindings[i].active)
                return bridgeCreate6OnShard(cast(int) i, type);
        }
        return -E_AFNOSUPPORT;
    }
    return bridgeCreate6OnShard(pickAutoShard(), type);
}

private ubyte[16] fromPtr16(const(ubyte)* p) @trusted @nogc nothrow
{
    ubyte[16] a;
    foreach (i; 0 .. 16)
        a[i] = p[i];
    return a;
}

private void toPtr16(ubyte* dst, const ref ubyte[16] src) @trusted @nogc nothrow
{
    foreach (i; 0 .. 16)
        dst[i] = src[i];
}

int bridgeBind6(int fd, const(ubyte)* ip6, int port) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null || ip6 is null)
        return -E_BADF;
    ubyte[16] a = fromPtr16(ip6);
    return errOf(b.ops.bindV6Fn(b.ctx, fd, a, cast(ushort) port));
}

int bridgeAccept6(int fd, ubyte* peerIp6, int* peerPort) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    int child;
    ubyte[16] pip6;
    ushort pport;
    immutable SocketError e = b.ops.acceptV6Fn(b.ctx, fd, child, pip6, pport);
    if (e != SocketError.ok)
        return errOf(e);
    if (peerIp6 !is null)
        toPtr16(peerIp6, pip6);
    if (peerPort !is null)
        *peerPort = pport;
    return child;
}

long bridgeSendTo6(int fd, const(ubyte)* ip6, int port, const(ubyte)* data, size_t len, ulong curMs) @trusted @nogc nothrow
{
    if (ip6 is null || (len > 0 && data is null))
        return -E_FAULT;
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    ubyte[16] a = fromPtr16(ip6);
    size_t txLen;
    const(ubyte)[] slice = len > 0 ? data[0 .. len] : null;
    immutable SocketError e = b.ops.sendToV6Fn(b.ctx, fd, a, cast(ushort) port,
            slice, curMs, b.txScratch[], txLen);
    pushShard(b, txLen);
    return e == SocketError.ok ? cast(long) len : errOf(e);
}

long bridgeRecvFrom6(int fd, ubyte* buf, size_t len, ubyte* srcIp6, int* srcPort) @trusted @nogc nothrow
{
    if (len > 0 && buf is null)
        return -E_FAULT;
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    size_t n;
    ubyte[16] sip6;
    ushort sport;
    ubyte[] slice = len > 0 ? buf[0 .. len] : null;
    immutable SocketError e = b.ops.recvFromV6Fn(b.ctx, fd, slice, n, sip6, sport);
    if (e == SocketError.ok)
    {
        if (srcIp6 !is null)
            toPtr16(srcIp6, sip6);
        if (srcPort !is null)
            *srcPort = sport;
        return cast(long) n;
    }
    return errOf(e);
}

int bridgeGetSockName6(int fd, ubyte* ip6, int* port) @trusted @nogc nothrow
{
    if (ip6 is null || port is null)
        return -E_FAULT;
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    ubyte[16] lip6;
    ushort lport;
    if (!b.ops.localOfV6Fn(b.ctx, fd, lip6, lport))
        return -E_NOTCONN;
    toPtr16(ip6, lip6);
    *port = lport;
    return 0;
}

int bridgeGetPeerName6(int fd, ubyte* ip6, int* port) @trusted @nogc nothrow
{
    if (ip6 is null || port is null)
        return -E_FAULT;
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    ubyte[16] pip6;
    ushort pport;
    if (!b.ops.peerOfV6Fn(b.ctx, fd, pip6, pport))
        return -E_NOTCONN;
    toPtr16(ip6, pip6);
    *port = pport;
    return 0;
}

int bridgeSetV6Only(int fd, int v6only) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    return errOf(b.ops.setV6OnlyFn(b.ctx, fd, v6only != 0));
}

/// setsockopt(TCP_FASTOPEN) for the Unikraft shim glue (ticket
/// 2fea09befc). 0 on success, negative errno otherwise.
int bridgeSetFastOpen(int fd, int backlog) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    return errOf(b.ops.setFastOpenFn(b.ctx, fd, backlog));
}

/// getsockopt(TCP_FASTOPEN) for the Unikraft shim glue: the armed
/// backlog, 0 when unset, negative errno on failure.
int bridgeGetFastOpen(int fd) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    return b.ops.getFastOpenFn(b.ctx, fd);
}

int bridgeGetV6Only(int fd) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    bool v6only;
    immutable SocketError e = b.ops.getV6OnlyFn(b.ctx, fd, v6only);
    if (e != SocketError.ok)
        return errOf(e);
    return v6only ? 1 : 0;
}

/// Bridge entry for SO_REUSEPORT policy on a shard-served descriptor
/// (ticket b121c32b13). The option state lives in the posix driver
/// shim: on Unikraft setsockopt(2) on the driver descriptor records
/// the flag in the shim table, and getsockopt(2) reads it back. This
/// entry keeps the bridge surface complete: it accepts the toggle for
/// descriptors the bridge owns and rejects closed or foreign ones.
/// The shard tables carry no reuse bit of their own.
bool bridgeSetReusePort(int fd, bool enabled) @trusted @nogc nothrow
{
    PosixShardBinding* owner = bindingForFd(fd);
    if (owner is null || !owner.active || owner.ops is null || owner.ops.isOpenFn is null)
        return false;
    return owner.ops.isOpenFn(owner.ctx, fd);
}

/// Creates a socket descriptor for the calling thread (ticket
/// b121c32b13). A bound thread lands on its shard. An unbound thread
/// on one shard uses that shard. On multi-shard systems the socket is
/// auto-assigned round-robin over the active shards; the caller
/// thread itself stays unbound, so a later bind still wins. Returns
/// -E_AFNOSUPPORT with no bridge, and -E_NOBUFS when the shard table
/// is exhausted.
int bridgeCreate(int type) @trusted @nogc nothrow
{
    if (registeredShardCount == 0)
        return -E_AFNOSUPPORT;
    SocketType kind;
    if (!socketTypeOf(type, kind))
        return -E_NOTSUP;
    immutable int bound = currentThreadPosixShard();
    if (bound >= 0)
        return bridgeCreateOnShard(bound, type);
    if (registeredShardCount == 1)
    {
        foreach (i; 0 .. POSIX_MAX_SHARDS)
        {
            if (shardBindings[i].active)
                return bridgeCreateOnShard(cast(int) i, type);
        }
        return -E_AFNOSUPPORT;
    }
    // Unbound on multi-shard: assign an active shard round-robin.
    // The caller runs this scan, so the chosen shard's own executor
    // performs the table-touching create.
    return bridgeCreateOnShard(pickAutoShard(), type);
}

/// Picks the (cursor mod count)-th active shard and bumps the cursor
/// (ticket b121c32b13). Pure bookkeeping over the binding table: no
/// shard table is touched, so any thread may call it. Returns -1 when
/// fewer than two shards are registered or none is active.
private int pickAutoShard() @trusted @nogc nothrow
{
    if (registeredShardCount < 2)
        return -1;
    immutable uint cursor = atomicLoad!(MemoryOrder.raw)(autoBindCursor);
    uint seen = 0;
    foreach (i; 0 .. POSIX_MAX_SHARDS)
    {
        if (!shardBindings[i].active)
            continue;
        if (seen == cursor % registeredShardCount)
        {
            atomicFetchAdd!(MemoryOrder.raw)(autoBindCursor, 1u);
            return cast(int) i;
        }
        seen += 1;
    }
    return -1;
}

/// Binds descriptor fd through its owning shard.
int bridgeBind(int fd, const(ubyte)* ip, int port) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null || ip is null)
        return -E_BADF;
    ubyte[4] a = fromPtr(ip);
    return errOf(b.ops.bindFn(b.ctx, fd, a, cast(ushort) port));
}

/// Places descriptor fd in LISTEN state through its owning shard.
int bridgeListen(int fd, int backlog) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    return errOf(b.ops.listenFn(b.ctx, fd, backlog));
}

/// Accepts one child connection on descriptor fd through its owning shard.
int bridgeAccept(int fd, ubyte* peerIp, int* peerPort) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    int child;
    ubyte[4] pip;
    ushort pport;
    immutable SocketError e = b.ops.acceptFn(b.ctx, fd, child, pip, pport);
    if (e != SocketError.ok)
        return errOf(e);
    if (peerIp !is null)
        toPtr(peerIp, pip);
    if (peerPort !is null)
        *peerPort = pport;
    return child;
}

/// Initiates a non-blocking connect on fd through its owning shard.
int bridgeConnect(int fd, const(ubyte)* ip, int port, ulong curMs) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null || ip is null)
        return -E_BADF;
    ubyte[4] a = fromPtr(ip);
    size_t txLen;
    immutable SocketError e = b.ops.connectFn(b.ctx, fd, a, cast(ushort) port,
            curMs, b.txScratch[], txLen);
    pushShard(b, txLen);
    return connectErrOf(e);
}

/// Sends bytes on fd through its owning shard and per-shard TX scratch buffer.
long bridgeSendTo(int fd, const(ubyte)* ip, int port, const(ubyte)* data, size_t len, ulong curMs) @trusted @nogc nothrow
{
    if (len > 0 && data is null)
        return -E_FAULT;
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    ubyte[4] a;
    if (ip !is null)
        a = fromPtr(ip);
    size_t written, txLen;
    const(ubyte)[] slice = len > 0 ? data[0 .. len] : null;
    immutable SocketError e = b.ops.sendToFn(b.ctx, fd, a, cast(ushort) port,
            slice, curMs, b.txScratch[], written, txLen);
    pushShard(b, txLen);
    return e == SocketError.ok ? cast(long) written : errOf(e);
}

/// Receives bytes from fd through its owning shard.
long bridgeRecvFrom(int fd, ubyte* buf, size_t len, ubyte* srcIp, int* srcPort) @trusted @nogc nothrow
{
    if (len > 0 && buf is null)
        return -E_FAULT;
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    size_t n;
    ubyte[4] sip;
    ushort sport;
    ubyte[] slice = len > 0 ? buf[0 .. len] : null;
    immutable SocketError e = b.ops.recvFromFn(b.ctx, fd, slice, n, sip, sport);
    if (e == SocketError.ok)
    {
        if (srcIp !is null)
            toPtr(srcIp, sip);
        if (srcPort !is null)
            *srcPort = sport;
        return cast(long) n;
    }
    if (e == SocketError.closed && b.ops.atEofFn(b.ctx, fd))
        return 0;
    return errOf(e);
}

/// shutdown(2) through its owning shard (how: 0=RD, 1=WR, 2=RDWR).
int bridgeShutdown(int fd, int how, ulong curMs) @trusted @nogc nothrow
{
    if (how < 0 || how > 2)
        return -E_INVAL;
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    SocketError e = SocketError.ok;
    if (how == 0 || how == 2)
    {
        e = b.ops.shutdownReadFn(b.ctx, fd);
        if (e != SocketError.ok)
            return errOf(e);
    }
    if (how == 1 || how == 2)
    {
        size_t txLen;
        e = b.ops.shutdownWriteFn(b.ctx, fd, curMs, b.txScratch[], txLen);
        pushShard(b, txLen);
        if (e != SocketError.ok)
            return errOf(e);
    }
    return 0;
}

/// Closes fd through its owning shard and flushes any FIN/RST frame.
int bridgeClose(int fd, ulong curMs) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    size_t txLen;
    immutable SocketError e = b.ops.closeFn(b.ctx, fd, curMs, b.txScratch[], txLen);
    pushShard(b, txLen);
    return errOf(e);
}

/// Reads the local endpoint of fd through its owning shard.
int bridgeGetSockName(int fd, ubyte* ip, int* port) @trusted @nogc nothrow
{
    if (ip is null || port is null)
        return -E_FAULT;
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    ubyte[4] lip;
    ushort lport;
    if (!b.ops.localOfFn(b.ctx, fd, lip, lport))
        return -E_NOTCONN;
    toPtr(ip, lip);
    *port = lport;
    return 0;
}

/// Reads the peer endpoint of fd through its owning shard.
int bridgeGetPeerName(int fd, ubyte* ip, int* port) @trusted @nogc nothrow
{
    if (ip is null || port is null)
        return -E_FAULT;
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return -E_BADF;
    ubyte[4] pip;
    ushort pport;
    if (!b.ops.peerOfFn(b.ctx, fd, pip, pport))
        return -E_NOTCONN;
    toPtr(ip, pip);
    *port = pport;
    return 0;
}

/// Reads and clears positive SO_ERROR for fd, or a negative errno if fd is invalid.
int bridgeGetSockOptError(int fd) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null || !b.ops.isOpenFn(b.ctx, fd))
        return -E_BADF;
    return errnoOf(b.ops.takeSoftErrorFn(b.ctx, fd));
}

/// Stores the opaque OS socket handle inside fd's owning shard slot.
void bridgeSetSockHandle(int fd, void* handle) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b !is null)
        b.ops.setOsSockHandleFn(b.ctx, fd, handle);
}

/// Reads the opaque OS socket handle from fd's owning shard slot.
void* bridgeGetSockHandle(int fd) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return null;
    return b.ops.osSockHandleOfFn(b.ctx, fd);
}

/// Stores the opaque OS socket handle on shardId after verifying ownership.
void bridgeSetSockHandleOnShard(int shardId, int fd, void* handle) @trusted @nogc nothrow
{
    if (shardId < 0 || shardId >= POSIX_MAX_SHARDS || fd < 0)
        return;
    PosixShardBinding* b = &shardBindings[shardId];
    if (!b.active || b.ctx is null || b.ops is null || fd < b.fdBase || fd >= b.fdEnd)
        return;
    b.ops.setOsSockHandleFn(b.ctx, fd, handle);
}

/// Reads the opaque OS socket handle on shardId after verifying ownership.
void* bridgeGetSockHandleOnShard(int shardId, int fd) @trusted @nogc nothrow
{
    if (shardId < 0 || shardId >= POSIX_MAX_SHARDS || fd < 0)
        return null;
    PosixShardBinding* b = &shardBindings[shardId];
    if (!b.active || b.ctx is null || b.ops is null || fd < b.fdBase || fd >= b.fdEnd)
        return null;
    return b.ops.osSockHandleOfFn(b.ctx, fd);
}

/// Queries whether descriptor fd is currently open in its owning shard.
bool bridgeIsOpen(int fd) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
        return false;
    return b.ops.isOpenFn(b.ctx, fd);
}

/// Queries readiness, open status, and EOF state for fd from its owning shard.
bool bridgeQueryReadiness(int fd, out ubyte readiness, out bool open, out bool eof) @trusted @nogc nothrow
{
    PosixShardBinding* b = bindingForFd(fd);
    if (b is null)
    {
        readiness = 0;
        open = false;
        eof = false;
        return false;
    }
    readiness = b.ops.readyFn(b.ctx, fd);
    open = b.ops.isOpenFn(b.ctx, fd);
    eof = b.ops.atEofFn(b.ctx, fd);
    return true;
}

version (Unikraft)
{
    extern (C) @nogc nothrow ulong ukplat_monotonic_clock();
    extern (C) @nogc nothrow void netkraft_posix_wake_shard(int shardId, int fd, int evset,
            int evclr);

    private void ukDefaultWake(int shardId, int fd, int evset, int evclr, void* ctx) @trusted @nogc nothrow
    {
        netkraft_posix_wake_shard(shardId, fd, evset, evclr);
    }

    private ulong nowMs() @trusted
    {
        return ukplat_monotonic_clock() / 1_000_000UL;
    }

    /// Register the default TestLimits descriptor table and frame sink
    /// that the C socket driver drives.
    extern (C) void netkraft_posix_register(SocketTable* table, GlueFlush flush) @trusted
    {
        registerPosixTable!TestLimits(table, flush);
    }

    extern (C) int netkraft_posix_fd_shard(int fd) @trusted
    {
        return posixShardForFd(fd);
    }

    extern (C) int netkraft_posix_shard_count() @trusted
    {
        return posixShardCount();
    }

    extern (C) int netkraft_posix_create_on_shard(int shardId, int type) @trusted
    {
        return bridgeCreateOnShard(shardId, type);
    }

    /// Chooses the next auto-assignment shard for an unbound caller
    /// (ticket b121c32b13). Bookkeeping only: the driver shim calls
    /// this on the caller thread before routing, so the chosen shard's
    /// own executor runs the create. -1 = auto-assignment off.
    extern (C) int netkraft_posix_autobind_shard() @trusted @nogc nothrow
    {
        return pickAutoShard();
    }

    extern (C) int netkraft_posix_bind_thread_shard(int shardId) @trusted
    {
        return bindThreadToPosixShard(shardId) ? 0 : -E_INVAL;
    }

    extern (C) int netkraft_posix_thread_shard() @trusted
    {
        return currentThreadPosixShard();
    }

    extern (C) void netkraft_posix_set_sock_handle(int fd, void* handle) @trusted
    {
        bridgeSetSockHandle(fd, handle);
    }

    extern (C) void* netkraft_posix_get_sock_handle(int fd) @trusted
    {
        return bridgeGetSockHandle(fd);
    }

    extern (C) void netkraft_posix_set_sock_handle_on_shard(int shardId, int fd, void* handle) @trusted
    {
        bridgeSetSockHandleOnShard(shardId, fd, handle);
    }

    extern (C) void* netkraft_posix_get_sock_handle_on_shard(int shardId, int fd) @trusted
    {
        return bridgeGetSockHandleOnShard(shardId, fd);
    }

    extern (C) int netkraft_posix_create(int type) @trusted
    {
        return bridgeCreate(type);
    }

    extern (C) int netkraft_posix_bind(int fd, const(ubyte)* ip, int port) @trusted
    {
        return bridgeBind(fd, ip, port);
    }

    extern (C) int netkraft_posix_listen(int fd, int backlog) @trusted
    {
        return bridgeListen(fd, backlog);
    }

    extern (C) int netkraft_posix_accept(int fd, ubyte* peerIp, int* peerPort) @trusted
    {
        return bridgeAccept(fd, peerIp, peerPort);
    }

    extern (C) int netkraft_posix_connect(int fd, const(ubyte)* ip, int port) @trusted
    {
        return bridgeConnect(fd, ip, port, nowMs());
    }

    extern (C) long netkraft_posix_sendto(int fd, const(ubyte)* ip, int port,
            const(ubyte)* data, size_t len) @trusted
    {
        return bridgeSendTo(fd, ip, port, data, len, nowMs());
    }

    extern (C) long netkraft_posix_recvfrom(int fd, ubyte* buf, size_t len,
            ubyte* srcIp, int* srcPort) @trusted
    {
        return bridgeRecvFrom(fd, buf, len, srcIp, srcPort);
    }

    extern (C) int netkraft_posix_shutdown(int fd, int how) @trusted
    {
        return bridgeShutdown(fd, how, nowMs());
    }

    extern (C) int netkraft_posix_close(int fd) @trusted
    {
        return bridgeClose(fd, nowMs());
    }

    extern (C) int netkraft_posix_getsockname(int fd, ubyte* ip, int* port) @trusted
    {
        return bridgeGetSockName(fd, ip, port);
    }

    extern (C) int netkraft_posix_getpeername(int fd, ubyte* ip, int* port) @trusted
    {
        return bridgeGetPeerName(fd, ip, port);
    }

    /// SO_ERROR channel for getsockopt(2). Returns the sticky error as
    /// a positive errno (0 when none), because SO_ERROR carries a
    /// value, not a call status. A missing or closed descriptor returns
    /// a negative errno the C driver reports instead.
    extern (C) int netkraft_posix_getsockopt_error(int fd) @trusted
    {
        return bridgeGetSockOptError(fd);
    }

    extern (C) int netkraft_posix_create6(int type) @trusted
    {
        return bridgeCreate6(type);
    }

    extern (C) int netkraft_posix_create6_on_shard(int shardId, int type) @trusted
    {
        return bridgeCreate6OnShard(shardId, type);
    }

    extern (C) int netkraft_posix_bind6(int fd, const(ubyte)* ip6, int port) @trusted
    {
        return bridgeBind6(fd, ip6, port);
    }

    extern (C) int netkraft_posix_accept6(int fd, ubyte* peerIp6, int* peerPort) @trusted
    {
        return bridgeAccept6(fd, peerIp6, peerPort);
    }

    extern (C) long netkraft_posix_sendto6(int fd, const(ubyte)* ip6, int port,
            const(ubyte)* data, size_t len) @trusted
    {
        return bridgeSendTo6(fd, ip6, port, data, len, nowMs());
    }

    extern (C) long netkraft_posix_recvfrom6(int fd, ubyte* buf, size_t len,
            ubyte* srcIp6, int* srcPort) @trusted
    {
        return bridgeRecvFrom6(fd, buf, len, srcIp6, srcPort);
    }

    extern (C) int netkraft_posix_getsockname6(int fd, ubyte* ip6, int* port) @trusted
    {
        return bridgeGetSockName6(fd, ip6, port);
    }

    extern (C) int netkraft_posix_getpeername6(int fd, ubyte* ip6, int* port) @trusted
    {
        return bridgeGetPeerName6(fd, ip6, port);
    }

    extern (C) int netkraft_posix_set_v6only(int fd, int v6only) @trusted
    {
        return bridgeSetV6Only(fd, v6only);
    }

    extern (C) int netkraft_posix_get_v6only(int fd) @trusted
    {
        return bridgeGetV6Only(fd);
    }

    /// TCP Fast Open backlog set for the Unikraft shim (ticket
    /// 2fea09befc). 0 on success, negative errno otherwise.
    extern (C) int netkraft_posix_set_fastopen(int fd, int backlog) @trusted
    {
        return bridgeSetFastOpen(fd, backlog);
    }

    /// TCP Fast Open backlog query: the armed backlog, 0 when unset,
    /// negative errno on failure.
    extern (C) int netkraft_posix_get_fastopen(int fd) @trusted
    {
        return bridgeGetFastOpen(fd);
    }
}

@("dual-stack SocketTable: AF_INET6 IPV6_V6ONLY, UDPv6 sendtoV6/recvfromV6, and IPv4-mapped")
@trusted unittest
{
    import netkraft.net.ipv4.dispatch : Ipv4Config;
    import netkraft.net.ipv6.dispatch : Ipv6Config;

    Ipv4Config c4a, c4b;
    c4a.localIp = [10, 88, 0, 1];
    c4a.netmask = [255, 255, 255, 0];
    c4a.localMac = [0x02, 0, 0, 0, 0, 0x01];
    c4b.localIp = [10, 88, 0, 2];
    c4b.netmask = [255, 255, 255, 0];
    c4b.localMac = [0x02, 0, 0, 0, 0, 0x02];

    Ipv6Config c6a, c6b;
    c6a.localIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    c6a.localMac = c4a.localMac;
    c6b.localIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    c6b.localMac = c4b.localMac;

    Ipv4Stack s4a, s4b;
    Ipv6Stack s6a, s6b;
    assert(s4a.init(c4a) && s4b.init(c4b));
    assert(s6a.init(c6a) && s6b.init(c6b));
    s6a.ndp.insertStatic(c6b.localIp, c6b.localMac, 0);
    s6b.ndp.insertStatic(c6a.localIp, c6a.localMac, 0);

    UdpEndpoint ua, ub;
    TcpEndpoint ta, tb;
    SocketTable tblA, tblB;
    assert(tblA.link(&s4a, &ua, &ta) && tblA.linkV6(&s6a));
    assert(tblB.link(&s4b, &ub, &tb) && tblB.linkV6(&s6b));

    int fdA = tblA.socketV6(SocketType.dgram);
    int fdB = tblB.socketV6(SocketType.dgram);
    assert(fdA >= 0 && fdB >= 0);

    bool v6Only;
    assert(tblA.getIpv6V6Only(fdA, v6Only) == SocketError.ok && !v6Only);
    assert(tblA.setIpv6V6Only(fdA, true) == SocketError.ok);
    assert(tblA.getIpv6V6Only(fdA, v6Only) == SocketError.ok && v6Only);

    // IPV6_V6ONLY = true rejects IPv4-mapped destination
    immutable ubyte[16] mappedB = IpAddr.v4(c4b.localIp).toIpv4Mapped().asV6();
    ubyte[1518] frame;
    size_t txLen;
    immutable ubyte[4] ping = ['p', 'i', 'n', 'g'];
    assert(tblA.sendToV6(fdA, mappedB, 7000, ping[], 100, frame[], txLen) == SocketError.invalid);

    // Restore dual-stack and exchange native IPv6 UDP datagram
    assert(tblA.setIpv6V6Only(fdA, false) == SocketError.ok);
    ubyte[16] any6;
    assert(tblB.bindV6(fdB, any6, 7000) == SocketError.ok);
    assert(tblA.sendToV6(fdA, c6b.localIp, 7000, ping[], 100, frame[], txLen) == SocketError.ok);
    assert(txLen > 0);

    ubyte[1518] reply;
    assert(tblB.ingest(frame[0 .. txLen], 110, reply[]) == 0);
    ubyte[64] rxBuf;
    size_t nread;
    ubyte[16] src6;
    ushort srcPort;
    assert(tblB.recvFromV6(fdB, rxBuf[], nread, src6, srcPort) == SocketError.ok);
    assert(nread == 4 && rxBuf[0 .. 4] == ping[] && src6 == c6a.localIp);
}

@("TFO Stage B: cookie cache TTL/LRU/forget, dual-stack 2-conn early data, reject, RTO fallback, cold ARP")
@trusted unittest
{
    import netkraft.net.ipv4.dispatch : Ipv4Config;
    import netkraft.net.ipv6.dispatch : Ipv6Config;
    import netkraft.net.wire.headers : ETH_HLEN, IPV4_HLEN_MIN, TCP_HLEN_MIN, TcpHeader, parseTcpHeader;
    import netkraft.net.wire.slice : PacketSlice;

    ubyte[1518] closeBuf;
    void closeFd(ref SocketTable t, int fd, ulong ms)
    {
        size_t clen;
        t.close(fd, ms, closeBuf[], clen);
    }

    // 1. Cookie cache store, lookup, TTL expiry, forget, and LRU eviction.
    SocketTable ct;
    ct.setTfoCookieTtlMs(100);
    ubyte[4] ip4a = [10, 0, 0, 1];
    ubyte[16] zero6;
    ubyte[8] c8 = [1, 2, 3, 4, 5, 6, 7, 8];
    ubyte[16] outC;
    ubyte outLen;
    assert(!ct.tfoCacheLookup(false, ip4a, zero6, 10, outC, outLen));
    assert(!ct.tfoCacheStore(false, ip4a, zero6, c8[0 .. 3], 10)); // odd length rejected
    assert(ct.tfoCacheStore(false, ip4a, zero6, c8[], 10));
    assert(ct.tfoCacheLookup(false, ip4a, zero6, 50, outC, outLen));
    assert(outLen == 8 && outC[0 .. 8] == c8[]);
    assert(!ct.tfoCacheLookup(false, ip4a, zero6, 120, outC, outLen)); // TTL expired
    assert(ct.tfoCacheStore(false, ip4a, zero6, c8[], 200));
    assert(ct.tfoCacheForget(false, ip4a, zero6));
    assert(!ct.tfoCacheLookup(false, ip4a, zero6, 201, outC, outLen));

    // LRU eviction fills all TFO_CLIENT_CACHE_CAP slots and evicts the oldest.
    ct.setTfoCookieTtlMs(10_000);
    foreach (i; 0 .. SocketTable.TFO_CLIENT_CACHE_CAP)
    {
        ubyte[4] peer = [10, 1, cast(ubyte)(i / 256), cast(ubyte)(i % 256)];
        assert(ct.tfoCacheStore(false, peer, zero6, c8[], 1000 + i));
    }
    ubyte[4] oldestPeer = [10, 1, 0, 0];
    ubyte[4] secondPeer = [10, 1, 0, 1];
    assert(ct.tfoCacheLookup(false, oldestPeer, zero6, 2000, outC, outLen)); // touch 0
    ubyte[4] newPeer = [10, 2, 0, 1];
    assert(ct.tfoCacheStore(false, newPeer, zero6, c8[], 2001));
    assert(ct.tfoCacheLookup(false, oldestPeer, zero6, 2002, outC, outLen));
    assert(!ct.tfoCacheLookup(false, secondPeer, zero6, 2002, outC, outLen)); // evicted

    // 2. Dual-stack 2-connection TFO round-trip (IPv4 + IPv6).
    Ipv4Config c4a, c4b;
    c4a.localIp = [10, 88, 0, 1];
    c4a.netmask = [255, 255, 255, 0];
    c4a.localMac = [0x02, 0, 0, 0, 0, 0x01];
    c4b.localIp = [10, 88, 0, 2];
    c4b.netmask = [255, 255, 255, 0];
    c4b.localMac = [0x02, 0, 0, 0, 0, 0x02];
    Ipv6Config c6a, c6b;
    c6a.localIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    c6a.localMac = c4a.localMac;
    c6b.localIp = [0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    c6b.localMac = c4b.localMac;

    Ipv4Stack s4a, s4b;
    Ipv6Stack s6a, s6b;
    assert(s4a.init(c4a) && s4b.init(c4b));
    assert(s6a.init(c6a) && s6b.init(c6b));
    s4a.arp.update(c4b.localIp, c4b.localMac, 0);
    s4b.arp.update(c4a.localIp, c4a.localMac, 0);
    s6a.ndp.insertStatic(c6b.localIp, c6b.localMac, 0);
    s6b.ndp.insertStatic(c6a.localIp, c6a.localMac, 0);

    UdpEndpoint ua, ub;
    TcpEndpoint ta, tb;
    SocketTable cli, srv;
    assert(cli.link(&s4a, &ua, &ta) && cli.linkV6(&s6a));
    assert(srv.link(&s4b, &ub, &tb) && srv.linkV6(&s6b));

    int l4 = srv.socket(SocketType.stream);
    assert(l4 >= 0 && srv.bind(l4, c4b.localIp, 8080) == SocketError.ok
            && srv.listen(l4, 8) == SocketError.ok
            && srv.setFastOpen(l4, 4) == SocketError.ok);
    int l6 = srv.socketV6(SocketType.stream);
    assert(l6 >= 0 && srv.bindV6(l6, c6b.localIp, 8081) == SocketError.ok
            && srv.listen(l6, 8) == SocketError.ok
            && srv.setFastOpen(l6, 4) == SocketError.ok);

    ubyte[1518] f1, f2, rx;
    size_t txLen, wr, rn;
    immutable ubyte[9] req = ['G', 'E', 'T', ' ', '/', ' ', 't', 'f', 'o'];

    // IPv4 conn 1: cookie miss -> request option.
    int fd1 = cli.socket(SocketType.stream);
    assert(cli.setFastOpenConnect(fd1, true) == SocketError.ok && cli.fastOpenConnect(fd1) == 1);
    assert(cli.connectFastOpen(fd1, c4b.localIp, 8080, req[], 100, f1[], wr, txLen)
            == SocketError.wouldBlock && wr == 0 && txLen > 0);
    assert(cli.tfoStats.clientRequestsSent == 1);
    size_t slen = srv.ingest(f1[0 .. txLen], 101, f2[]);
    assert(slen > 0);
    assert(cli.ingest(f2[0 .. slen], 102, f1[]) > 0);
    assert(cli.tfoStats.clientCookiesStored == 1);
    int ch1;
    ubyte[4] pip4;
    ushort pport;
    assert(srv.accept(l4, ch1, pip4, pport) == SocketError.ok);
    closeFd(cli, fd1, 103);
    closeFd(srv, ch1, 103);

    // IPv4 conn 2: cache hit -> SYN carries cookie + early data.
    int fd2 = cli.socket(SocketType.stream);
    assert(cli.connectFastOpen(fd2, c4b.localIp, 8080, req[], 200, f1[], wr, txLen)
            == SocketError.ok && wr == req.length && txLen > 0);
    assert(cli.tfoStats.clientEarlySent == 1 && cli.tfoStats.clientEarlyBytes == req.length);
    slen = srv.ingest(f1[0 .. txLen], 201, f2[]);
    assert(slen > 0);
    int ch2;
    assert(srv.accept(l4, ch2, pip4, pport) == SocketError.ok);
    assert(srv.recv(ch2, rx[], rn) == SocketError.ok && rn == req.length && rx[0 .. rn] == req[]);
    cli.ingest(f2[0 .. slen], 202, f1[]);
    closeFd(cli, fd2, 203);
    closeFd(srv, ch2, 203);

    // IPv6 conn 1 + conn 2: cookie earn and early data over native IPv6.
    int v1 = cli.socketV6(SocketType.stream);
    assert(cli.connectFastOpen6(v1, c6b.localIp, 8081, req[], 300, f1[], wr, txLen)
            == SocketError.wouldBlock && wr == 0 && txLen > 0);
    slen = srv.ingest(f1[0 .. txLen], 301, f2[]);
    assert(slen > 0 && cli.ingest(f2[0 .. slen], 302, f1[]) > 0);
    assert(cli.tfoStats.clientCookiesStored == 2);
    int chv1;
    assert(srv.accept(l6, chv1, pip4, pport) == SocketError.ok);
    closeFd(cli, v1, 303);
    closeFd(srv, chv1, 303);

    int v2 = cli.socketV6(SocketType.stream);
    assert(cli.connectFastOpen6(v2, c6b.localIp, 8081, req[], 400, f1[], wr, txLen)
            == SocketError.ok && wr == req.length && txLen > 0);
    slen = srv.ingest(f1[0 .. txLen], 401, f2[]);
    assert(slen > 0);
    int chv2;
    assert(srv.accept(l6, chv2, pip4, pport) == SocketError.ok);
    assert(srv.recv(chv2, rx[], rn) == SocketError.ok && rn == req.length && rx[0 .. rn] == req[]);
    closeFd(cli, v2, 403);
    closeFd(srv, chv2, 403);

    // 3. Server cookie rejection: early data unacked -> retransmit + cookie forget.
    ubyte[8] badCookie = [0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4];
    assert(cli.tfoCacheStore(false, c4b.localIp, zero6, badCookie[], 500));
    int fd3 = cli.socket(SocketType.stream);
    assert(cli.connectFastOpen(fd3, c4b.localIp, 8080, req[], 501, f1[], wr, txLen)
            == SocketError.ok && wr == req.length);
    slen = srv.ingest(f1[0 .. txLen], 502, f2[]);
    assert(slen > 0);
    size_t ackLen = cli.ingest(f2[0 .. slen], 503, f1[]);
    assert(ackLen > 0);
    assert(!cli.tfoCacheLookup(false, c4b.localIp, zero6, 504, outC, outLen));
    size_t fl;
    assert(cli.flushOnePendingTx(505, f1[], fl) && fl > 0);
    closeFd(cli, fd3, 506);

    // 4. One-shot RTO fallback drops cached cookie and sends plain SYN.
    assert(cli.tfoCacheStore(false, c4b.localIp, zero6, c8[], 600));
    int fd4 = cli.socket(SocketType.stream);
    assert(cli.connectFastOpen(fd4, c4b.localIp, 8080, req[], 601, f1[], wr, txLen)
            == SocketError.ok && wr == req.length);
    immutable ulong fbBefore = cli.tfoStats.clientFallbacks;
    size_t ttx = 0;
    foreach (_; 0 .. 16)
    {
        if (cli.tickTimers(4000, f1[], ttx) == 0)
            break;
        if (cli.tfoStats.clientFallbacks > fbBefore)
            break;
    }
    assert(ttx > 0);
    assert(cli.tfoStats.clientFallbacks == fbBefore + 1);
    assert(!cli.tfoCacheLookup(false, c4b.localIp, zero6, 4001, outC, outLen));
    // Verify retransmitted SYN carries no kind-34 option and no payload.
    auto tps = PacketSlice(f1[ETH_HLEN + IPV4_HLEN_MIN .. ttx]);
    TcpHeader rth;
    assert(parseTcpHeader(tps, rth));
    RcvOptions rro;
    parseOptions(f1[ETH_HLEN + IPV4_HLEN_MIN + TCP_HLEN_MIN .. ETH_HLEN + IPV4_HLEN_MIN + rth.headerLength()], rro);
    assert(!rro.hasTfo && ttx == ETH_HLEN + IPV4_HLEN_MIN + rth.headerLength());
    closeFd(cli, fd4, 4002);

    // 5. Cold ARP holds TFO SYN (tfoSynNeverSent) without falling back.
    Ipv4Stack s4Cold;
    assert(s4Cold.init(c4a));
    SocketTable coldCli;
    assert(coldCli.link(&s4Cold, &ua, &ta));
    assert(coldCli.tfoCacheStore(false, c4b.localIp, zero6, c8[], 700));
    int fd5 = coldCli.socket(SocketType.stream);
    assert(coldCli.connectFastOpen(fd5, c4b.localIp, 8080, req[], 701, f1[], wr, txLen)
            == SocketError.ok && wr == req.length);
    s4Cold.arp.update(c4b.localIp, c4b.localMac, 702);
    assert(coldCli.connectPoll(fd5, 703, f1[], txLen) == SocketError.wouldBlock && txLen > 0);
    assert(coldCli.tfoStats.clientFallbacks == 0);
    assert(coldCli.tfoCacheLookup(false, c4b.localIp, zero6, 704, outC, outLen));
    closeFd(coldCli, fd5, 705);
}
