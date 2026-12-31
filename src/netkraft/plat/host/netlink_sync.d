/// Dependency-free -betterC Linux AF_NETLINK (NETLINK_ROUTE) client.
///
/// Subscribes to IPv4/IPv6 route and ARP/NDP neighbor multicast groups on a
/// single non-blocking socket, parses netlink messages without heap
/// allocation, and fans updates out to all active SocketShardT shards through
/// lock-free SPSC rings.
module netkraft.plat.host.netlink_sync;

import core.atomic : MemoryOrder, atomicLoad, atomicStore;
import core.stdc.errno : errno, EAGAIN, EINTR, ENOBUFS, EWOULDBLOCK;
import core.sys.posix.unistd : posixClose = close;
import netkraft.meta.config : SocketLimits;
import netkraft.net.flow_steer : MAX_FLOW_SHARDS;
import netkraft.net.ipv4.route : DEFAULT_ROUTE_MTU;
import netkraft.net.ipv6.route : IPV6_DEFAULT_ROUTE_MTU;
import netkraft.plat.host.time : monotonicNs;
import netkraft.posix.shard : SocketShardT;

@safe @nogc nothrow:

// Linux socket and rtnetlink UAPI constants (<linux/netlink.h>, <linux/rtnetlink.h>).
private enum int AF_NETLINK = 16;
private enum int NETLINK_ROUTE = 0;
private enum int SOCK_RAW = 3;
private enum int SOCK_NONBLOCK = 0x800;
private enum int SOCK_CLOEXEC = 0x80000;
private enum int SOL_SOCKET = 1;
private enum int SO_RCVBUF = 8;
private enum int MSG_TRUNC = 0x20;
private enum int NETLINK_DEFAULT_RCVBUF = 262_144;
private enum ulong NETLINK_DUMP_STAGE_TIMEOUT_NS = 2_000_000_000UL;
private enum ulong NETLINK_RESYNC_MIN_BACKOFF_NS = 100_000_000UL;
private enum ulong NETLINK_RESYNC_MAX_BACKOFF_NS = 5_000_000_000UL;
private enum int AF_INET = 2;
private enum int AF_INET6 = 10;

private enum uint RTMGRP_NEIGH = 4u;
private enum uint RTMGRP_IPV4_ROUTE = 0x40u;
private enum uint RTMGRP_IPV6_ROUTE = 0x400u;

private enum ushort NLMSG_NOOP = 1;
private enum ushort NLMSG_ERROR = 2;
private enum ushort NLMSG_DONE = 3;

private enum ushort NLM_F_REQUEST = 0x0001;
private enum ushort NLM_F_ROOT = 0x0100;
private enum ushort NLM_F_MATCH = 0x0200;
private enum ushort NLM_F_DUMP = NLM_F_ROOT | NLM_F_MATCH;

private enum ushort RTM_NEWROUTE = 24;
private enum ushort RTM_DELROUTE = 25;
private enum ushort RTM_GETROUTE = 26;
private enum ushort RTM_NEWNEIGH = 28;
private enum ushort RTM_DELNEIGH = 29;
private enum ushort RTM_GETNEIGH = 30;

private enum ubyte RT_TABLE_UNSPEC = 0;
private enum ubyte RT_TABLE_MAIN = 254;
private enum ubyte RTN_UNICAST = 1;

private enum ushort RTA_DST = 1;
private enum ushort RTA_OIF = 4;
private enum ushort RTA_GATEWAY = 5;
private enum ushort RTA_PRIORITY = 6;
private enum ushort RTA_METRICS = 8;
private enum ushort RTAX_MTU = 2;

private enum ushort NDA_DST = 1;
private enum ushort NDA_LLADDR = 2;

private enum ushort NUD_REACHABLE = 0x02;
private enum ushort NUD_STALE = 0x04;
private enum ushort NUD_DELAY = 0x08;
private enum ushort NUD_PROBE = 0x10;
private enum ushort NUD_FAILED = 0x20;
private enum ushort NUD_PERMANENT = 0x80;
private enum ushort NUD_VALID_MASK = NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE | NUD_PERMANENT;

private enum size_t NLMSG_HDRLEN = 16;
private enum size_t RTMSG_LEN = 12;
private enum size_t NDMSG_LEN = 12;
private enum size_t RTA_HDRLEN = 4;
private enum size_t IFNAME_MAX = 16;

extern (C) private struct SockAddrNl
{
    ushort nl_family;
    ushort nl_pad;
    uint nl_pid;
    uint nl_groups;
}

extern (C) private struct NlMsgHdr
{
    uint nlmsg_len;
    ushort nlmsg_type;
    ushort nlmsg_flags;
    uint nlmsg_seq;
    uint nlmsg_pid;
}

extern (C) private struct RtMsg
{
    ubyte rtm_family;
    ubyte rtm_dst_len;
    ubyte rtm_src_len;
    ubyte rtm_tos;
    ubyte rtm_table;
    ubyte rtm_protocol;
    ubyte rtm_scope;
    ubyte rtm_type;
    uint rtm_flags;
}

extern (C) private struct NdMsg
{
    ubyte ndm_family;
    ubyte ndm_pad1;
    ushort ndm_pad2;
    int ndm_ifindex;
    ushort ndm_state;
    ubyte ndm_flags;
    ubyte ndm_type;
}

extern (C) private struct RtAttr
{
    ushort rta_len;
    ushort rta_type;
}

static assert(SockAddrNl.sizeof == 12);
static assert(NlMsgHdr.sizeof == 16);
static assert(RtMsg.sizeof == 12);
static assert(NdMsg.sizeof == 12);
static assert(RtAttr.sizeof == 4);

private extern (C) @nogc nothrow
{
    int socket(int domain, int type, int protocol);
    int bind(int sockfd, const(void)* addr, uint addrlen);
    int getsockname(int sockfd, void* addr, uint* addrlen);
    int setsockopt(int sockfd, int level, int optname, const(void)* optval, uint optlen);
    ptrdiff_t recv(int sockfd, void* buf, size_t len, int flags);
    ptrdiff_t send(int sockfd, const(void)* buf, size_t len, int flags);
    uint if_nametoindex(const(char)* ifname);
}

private size_t nlAlign(size_t len) pure
{
    return (len + 3) & ~cast(size_t) 3;
}

private uint readU32Host(const(ubyte)[] b) pure
{
    return cast(uint) b[0]
        | (cast(uint) b[1] << 8)
        | (cast(uint) b[2] << 16)
        | (cast(uint) b[3] << 24);
}

private ushort readU16Host(const(ubyte)[] b) pure
{
    return cast(ushort)(cast(ushort) b[0] | (cast(ushort) b[1] << 8));
}

private int readI32Host(const(ubyte)[] b) pure
{
    return cast(int) readU32Host(b);
}

/// Converts an IPv4 CIDR prefix length (0..32) to a big-endian netmask.
ubyte[4] prefixLenToNetmask4(ubyte prefixLen) pure
{
    if (prefixLen == 0)
        return [0, 0, 0, 0];
    if (prefixLen >= 32)
        return [255, 255, 255, 255];
    immutable uint mask = 0xFFFFFFFFu << (32 - prefixLen);
    return [
        cast(ubyte)(mask >> 24),
        cast(ubyte)(mask >> 16),
        cast(ubyte)(mask >> 8),
        cast(ubyte)(mask & 0xFF),
    ];
}

/// Parsed route or neighbor update kind.
enum NetlinkEventKind : ubyte
{
    none = 0,
    routeAdd4 = 1,
    routeDel4 = 2,
    routeAdd6 = 3,
    routeDel6 = 4,
    neighAdd4 = 5,
    neighDel4 = 6,
    neighAdd6 = 7,
    neighDel6 = 8,
}

/// Normalized route or neighbor event extracted from a netlink message.
struct NetlinkEvent
{
    NetlinkEventKind kind;
    ubyte prefixLen;
    bool hasMac;
    ubyte[6] mac;
    uint ifindex;
    uint metric;
    ushort mtu;
    ubyte[4] ip4;
    ubyte[4] gw4;
    ubyte[16] ip6;
    ubyte[16] gw6;
}

private ushort parseMetricsMtu(const(ubyte)[] attrs) pure
{
    size_t off = 0;
    while (off + RTA_HDRLEN <= attrs.length)
    {
        immutable ushort rtaLen = readU16Host(attrs[off .. off + 2]);
        immutable ushort rtaType = readU16Host(attrs[off + 2 .. off + 4]);
        if (rtaLen < RTA_HDRLEN || off + rtaLen > attrs.length)
            break;
        const(ubyte)[] payload = attrs[off + RTA_HDRLEN .. off + rtaLen];
        if ((rtaType & 0x3FFF) == RTAX_MTU && payload.length >= 4)
        {
            immutable uint m = readU32Host(payload[0 .. 4]);
            return m > ushort.max ? ushort.max : cast(ushort) m;
        }
        immutable size_t step = nlAlign(rtaLen);
        if (step == 0)
            break;
        off += step;
    }
    return 0;
}

private bool parseRouteMsg(ushort nlType, const(ubyte)[] body_, uint filterIfIndex,
        out NetlinkEvent ev) pure
{
    ev = NetlinkEvent.init;
    if (body_.length < RTMSG_LEN)
        return false;

    immutable ubyte family = body_[0];
    immutable ubyte dstLen = body_[1];
    immutable ubyte table = body_[4];
    immutable ubyte rtmType = body_[7];
    if (family != AF_INET && family != AF_INET6)
        return false;
    if (table != RT_TABLE_MAIN && table != RT_TABLE_UNSPEC)
        return false;
    if (nlType == RTM_NEWROUTE && rtmType != RTN_UNICAST)
        return false;

    ev.prefixLen = dstLen;
    uint oif = 0;
    bool hasOif = false;

    const(ubyte)[] attrs = body_[RTMSG_LEN .. $];
    size_t off = 0;
    while (off + RTA_HDRLEN <= attrs.length)
    {
        immutable ushort rtaLen = readU16Host(attrs[off .. off + 2]);
        immutable ushort rtaType = cast(ushort)(readU16Host(attrs[off + 2 .. off + 4]) & 0x3FFF);
        if (rtaLen < RTA_HDRLEN || off + rtaLen > attrs.length)
            break;
        const(ubyte)[] payload = attrs[off + RTA_HDRLEN .. off + rtaLen];

        if (rtaType == RTA_OIF && payload.length >= 4)
        {
            oif = readU32Host(payload[0 .. 4]);
            hasOif = true;
        }
        else if (rtaType == RTA_DST)
        {
            if (family == AF_INET && payload.length >= 4)
                ev.ip4[0 .. 4] = payload[0 .. 4];
            else if (family == AF_INET6 && payload.length >= 16)
                ev.ip6[0 .. 16] = payload[0 .. 16];
        }
        else if (rtaType == RTA_GATEWAY)
        {
            if (family == AF_INET && payload.length >= 4)
                ev.gw4[0 .. 4] = payload[0 .. 4];
            else if (family == AF_INET6 && payload.length >= 16)
                ev.gw6[0 .. 16] = payload[0 .. 16];
        }
        else if (rtaType == RTA_PRIORITY && payload.length >= 4)
        {
            ev.metric = readU32Host(payload[0 .. 4]);
        }
        else if (rtaType == RTA_METRICS)
        {
            immutable ushort mtu = parseMetricsMtu(payload);
            if (mtu > 0)
                ev.mtu = mtu;
        }

        immutable size_t step = nlAlign(rtaLen);
        if (step == 0)
            break;
        off += step;
    }

    if (filterIfIndex != 0 && (!hasOif || oif != filterIfIndex))
        return false;
    ev.ifindex = oif;

    if (family == AF_INET)
    {
        if (dstLen > 32)
            return false;
        ev.kind = nlType == RTM_NEWROUTE ? NetlinkEventKind.routeAdd4 : NetlinkEventKind.routeDel4;
    }
    else
    {
        if (dstLen > 128)
            return false;
        ev.kind = nlType == RTM_NEWROUTE ? NetlinkEventKind.routeAdd6 : NetlinkEventKind.routeDel6;
    }
    return true;
}

private bool parseNeighMsg(ushort nlType, const(ubyte)[] body_, uint filterIfIndex,
        out NetlinkEvent ev) pure
{
    ev = NetlinkEvent.init;
    if (body_.length < NDMSG_LEN)
        return false;

    immutable ubyte family = body_[0];
    immutable int ifindex = readI32Host(body_[4 .. 8]);
    immutable ushort state = readU16Host(body_[8 .. 10]);
    if (family != AF_INET && family != AF_INET6)
        return false;
    if (ifindex <= 0)
        return false;
    if (filterIfIndex != 0 && cast(uint) ifindex != filterIfIndex)
        return false;

    ev.ifindex = cast(uint) ifindex;
    bool hasDst = false;

    const(ubyte)[] attrs = body_[NDMSG_LEN .. $];
    size_t off = 0;
    while (off + RTA_HDRLEN <= attrs.length)
    {
        immutable ushort rtaLen = readU16Host(attrs[off .. off + 2]);
        immutable ushort rtaType = cast(ushort)(readU16Host(attrs[off + 2 .. off + 4]) & 0x3FFF);
        if (rtaLen < RTA_HDRLEN || off + rtaLen > attrs.length)
            break;
        const(ubyte)[] payload = attrs[off + RTA_HDRLEN .. off + rtaLen];

        if (rtaType == NDA_DST)
        {
            if (family == AF_INET && payload.length >= 4)
            {
                ev.ip4[0 .. 4] = payload[0 .. 4];
                hasDst = true;
            }
            else if (family == AF_INET6 && payload.length >= 16)
            {
                ev.ip6[0 .. 16] = payload[0 .. 16];
                hasDst = true;
            }
        }
        else if (rtaType == NDA_LLADDR && payload.length >= 6)
        {
            ev.mac[0 .. 6] = payload[0 .. 6];
            ev.hasMac = true;
        }

        immutable size_t step = nlAlign(rtaLen);
        if (step == 0)
            break;
        off += step;
    }

    if (!hasDst)
        return false;

    if (nlType == RTM_DELNEIGH || (state & NUD_FAILED) != 0)
    {
        ev.kind = family == AF_INET ? NetlinkEventKind.neighDel4 : NetlinkEventKind.neighDel6;
        return true;
    }

    if ((state & NUD_VALID_MASK) == 0 || !ev.hasMac)
        return false;

    ev.kind = family == AF_INET ? NetlinkEventKind.neighAdd4 : NetlinkEventKind.neighAdd6;
    return true;
}

/// Parses a buffer of raw NETLINK_ROUTE messages into outEvents.
/// Returns the number of matching events written.
size_t parseNetlinkMessages(const(ubyte)[] buf, uint filterIfIndex,
        NetlinkEvent[] outEvents) pure
{
    bool sawDone;
    return parseNetlinkMessagesEx(buf, filterIfIndex, outEvents, sawDone);
}

/// Parses a buffer of raw NETLINK_ROUTE messages and reports NLMSG_DONE.
size_t parseNetlinkMessagesEx(const(ubyte)[] buf, uint filterIfIndex,
        NetlinkEvent[] outEvents, out bool sawDone) pure
{
    size_t consumedBytes;
    bool sawError;
    int errorCode;
    return parseNetlinkMessagesEx(buf, filterIfIndex, outEvents, sawDone,
            consumedBytes, sawError, errorCode, 0, 0);
}

/// Parses raw NETLINK_ROUTE messages, reports consumed byte offset for partial
/// draining, decodes NLMSG_ERROR, and validates NLMSG_DONE by seq and portid.
size_t parseNetlinkMessagesEx(const(ubyte)[] buf, uint filterIfIndex,
        NetlinkEvent[] outEvents, out bool sawDone, out size_t consumedBytes,
        out bool sawError, out int errorCode, uint expectedSeq = 0,
        uint expectedPid = 0) pure
{
    sawDone = false;
    consumedBytes = 0;
    sawError = false;
    errorCode = 0;
    size_t count = 0;
    size_t off = 0;
    while (off + NLMSG_HDRLEN <= buf.length && count < outEvents.length)
    {
        immutable uint msgLen = readU32Host(buf[off .. off + 4]);
        immutable ushort msgType = readU16Host(buf[off + 4 .. off + 6]);
        immutable uint msgSeq = readU32Host(buf[off + 8 .. off + 12]);
        immutable uint msgPid = readU32Host(buf[off + 12 .. off + 16]);
        if (msgLen < NLMSG_HDRLEN || off + msgLen > buf.length)
        {
            consumedBytes = buf.length;
            break;
        }

        const(ubyte)[] body_ = buf[off + NLMSG_HDRLEN .. off + msgLen];
        NetlinkEvent ev;
        bool emit = false;
        if (msgType == RTM_NEWROUTE || msgType == RTM_DELROUTE)
            emit = parseRouteMsg(msgType, body_, filterIfIndex, ev);
        else if (msgType == RTM_NEWNEIGH || msgType == RTM_DELNEIGH)
            emit = parseNeighMsg(msgType, body_, filterIfIndex, ev);
        else if (msgType == NLMSG_ERROR && body_.length >= 4)
        {
            immutable int code = readI32Host(body_[0 .. 4]);
            if (code != 0)
            {
                sawError = true;
                errorCode = code;
            }
        }

        if (emit)
        {
            outEvents[count] = ev;
            count += 1;
        }

        immutable size_t step = nlAlign(msgLen);
        if (step == 0)
        {
            consumedBytes = buf.length;
            break;
        }
        off += step;
        consumedBytes = off;

        if (msgType == NLMSG_DONE)
        {
            immutable bool seqOk = (expectedSeq == 0 || msgSeq == expectedSeq);
            immutable bool pidOk = (expectedPid == 0 || msgPid == expectedPid);
            if (seqOk && pidOk)
            {
                sawDone = true;
                break;
            }
        }
    }
    return count;
}

/// Applies one parsed netlink event to a single SocketShardT instance.
bool applyNetlinkEvent(SocketLimits L)(ref SocketShardT!L shard,
        const ref NetlinkEvent ev, ulong nowMs)
{
    if (!shard.initialized)
        return false;

    final switch (ev.kind)
    {
    case NetlinkEventKind.none:
        return false;
    case NetlinkEventKind.routeAdd4:
        immutable ubyte[4] mask = prefixLenToNetmask4(ev.prefixLen);
        immutable ushort mtu = ev.mtu > 0 ? ev.mtu : DEFAULT_ROUTE_MTU;
        return shard.stack.routes.addRoute(ev.ip4, mask, ev.gw4, ev.metric, mtu);
    case NetlinkEventKind.routeDel4:
        immutable ubyte[4] mask = prefixLenToNetmask4(ev.prefixLen);
        return shard.stack.routes.removeRoute(ev.ip4, mask);
    case NetlinkEventKind.routeAdd6:
        if (!shard.ipv6Enabled)
            return false;
        immutable ushort mtu6 = ev.mtu > 0 ? ev.mtu : IPV6_DEFAULT_ROUTE_MTU;
        return shard.stack6.routes.addRoute(ev.ip6, ev.prefixLen, ev.gw6, ev.metric, mtu6);
    case NetlinkEventKind.routeDel6:
        if (!shard.ipv6Enabled)
            return false;
        return shard.stack6.routes.removeRoute(ev.ip6, ev.prefixLen);
    case NetlinkEventKind.neighAdd4:
        if (!ev.hasMac)
            return false;
        shard.stack.arp.update(ev.ip4, ev.mac, nowMs);
        return true;
    case NetlinkEventKind.neighDel4:
        return shard.stack.arp.remove(ev.ip4);
    case NetlinkEventKind.neighAdd6:
        if (!shard.ipv6Enabled || !ev.hasMac)
            return false;
        shard.stack6.ndp.insertStatic(ev.ip6, ev.mac, nowMs);
        return true;
    case NetlinkEventKind.neighDel6:
        if (!shard.ipv6Enabled)
            return false;
        return shard.stack6.ndp.remove(ev.ip6);
    }
}

/// Lock-free single-producer single-consumer ring for netlink events.
struct NetlinkSpscRing(size_t Capacity = 64)
{
    static assert(Capacity >= 2 && (Capacity & (Capacity - 1)) == 0,
            "NetlinkSpscRing Capacity must be a power of two >= 2.");

    private enum size_t MASK = Capacity - 1;
    private NetlinkEvent[Capacity] slots;
    align(64) private shared size_t head;
    align(64) private shared size_t tail;

    /// Resets head and tail cursors during single-thread initialization.
    void reset() @trusted @nogc nothrow
    {
        atomicStore!(MemoryOrder.raw)(head, 0);
        atomicStore!(MemoryOrder.raw)(tail, 0);
    }

    /// Pushes one netlink event from the poller. Returns false if full.
    bool push(const ref NetlinkEvent ev) @trusted @nogc nothrow
    {
        immutable size_t t = atomicLoad!(MemoryOrder.raw)(tail);
        immutable size_t h = atomicLoad!(MemoryOrder.acq)(head);
        if ((t - h) >= Capacity)
            return false;
        slots[t & MASK] = ev;
        atomicStore!(MemoryOrder.rel)(tail, t + 1);
        return true;
    }

    /// Pops one netlink event for the consumer shard. Returns false if empty.
    bool pop(out NetlinkEvent ev) @trusted @nogc nothrow
    {
        immutable size_t h = atomicLoad!(MemoryOrder.raw)(head);
        immutable size_t t = atomicLoad!(MemoryOrder.acq)(tail);
        if (h == t)
            return false;
        ev = slots[h & MASK];
        atomicStore!(MemoryOrder.rel)(head, h + 1);
        return true;
    }
}

/// Single-poller to multi-shard fan-out bus for rtnetlink events.
struct NetlinkSyncBusT(ushort MaxShards = MAX_FLOW_SHARDS)
{
    static assert(MaxShards >= 1 && MaxShards <= MAX_FLOW_SHARDS);

@safe @nogc nothrow:
    private NetlinkSpscRing!256[MaxShards] rings;
    private ushort shardCount;
    private ulong droppedPushes_;

    /// Initializes rings for count active shards.
    void init(ushort count) @trusted
    {
        shardCount = count <= MaxShards ? count : MaxShards;
        droppedPushes_ = 0;
        foreach (s; 0 .. shardCount)
            rings[s].reset();
    }

    /// Publishes one event from shard 0 (poller) to all active shards.
    void broadcast(const ref NetlinkEvent ev) @trusted
    {
        foreach (ushort s; 0 .. shardCount)
        {
            if (!rings[s].push(ev))
                droppedPushes_ += 1;
        }
    }

    /// Returns total events dropped because a shard ring was full.
    ulong droppedPushes() const pure
    {
        return droppedPushes_;
    }

    /// Drains all queued netlink events into targetShard.
    size_t drainTo(SocketLimits L)(ushort targetShard, ref SocketShardT!L shard,
            ulong nowMs) @trusted
    {
        if (targetShard >= shardCount)
            return 0;
        size_t applied = 0;
        NetlinkEvent ev;
        while (rings[targetShard].pop(ev))
        {
            if (applyNetlinkEvent(shard, ev, nowMs))
                applied += 1;
        }
        return applied;
    }
}

/// Default rtnetlink sync bus sizing up to MAX_FLOW_SHARDS shards.
alias NetlinkSyncBus = NetlinkSyncBusT!MAX_FLOW_SHARDS;

/// Non-blocking Linux AF_NETLINK (NETLINK_ROUTE) monitor bound to one interface.
struct NetlinkSync
{
@safe @nogc nothrow:
    private int fd_ = -1;
    private uint ifindex_;
    private uint portId_;
    private uint seq_ = 1;
    private uint activeDumpSeq_;
    private ubyte dumpStep_;
    private bool dumpRetryPending_;
    private bool resyncNeeded_;
    private ulong dumpStageStartNs_;
    private ulong nextResyncAllowedNs_;
    private ulong resyncBackoffNs_;
    private ulong dumpTimeoutCount_;
    private ulong overflowCount_;
    private ulong truncatedCount_;
    private ulong errorCount_;
    private ubyte[16384] rxBuf_;
    private size_t rxOff_;
    private size_t rxLen_;

    /// Opens a non-blocking NETLINK_ROUTE socket filtered to ifname.
    bool open(const(char)[] ifname) @trusted
    {
        if (ifname.length == 0 || ifname.length >= IFNAME_MAX)
            return false;
        char[IFNAME_MAX] cName;
        foreach (i; 0 .. ifname.length)
            cName[i] = ifname[i];
        cName[ifname.length] = '\0';

        immutable uint idx = if_nametoindex(cName.ptr);
        if (idx == 0)
            return false;
        return openByIndex(idx);
    }

    /// Opens a non-blocking NETLINK_ROUTE socket filtered to ifindex.
    bool openByIndex(uint ifindex) @trusted
    {
        close();
        if (ifindex == 0)
            return false;

        immutable int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                NETLINK_ROUTE);
        if (fd < 0)
            return false;

        int rcvBuf = NETLINK_DEFAULT_RCVBUF;
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvBuf, cast(uint) rcvBuf.sizeof);

        SockAddrNl sa;
        sa.nl_family = AF_NETLINK;
        sa.nl_pid = 0;
        sa.nl_groups = RTMGRP_NEIGH | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;
        if (bind(fd, &sa, cast(uint) sa.sizeof) != 0)
        {
            posixClose(fd);
            return false;
        }

        SockAddrNl bound;
        uint boundLen = cast(uint) bound.sizeof;
        if (getsockname(fd, &bound, &boundLen) == 0 && boundLen >= bound.sizeof)
            portId_ = bound.nl_pid;
        else
            portId_ = 0;

        fd_ = fd;
        ifindex_ = ifindex;
        seq_ = 1;
        activeDumpSeq_ = 0;
        dumpStep_ = 0;
        dumpRetryPending_ = false;
        resyncNeeded_ = false;
        dumpStageStartNs_ = 0;
        nextResyncAllowedNs_ = 0;
        resyncBackoffNs_ = 0;
        dumpTimeoutCount_ = 0;
        overflowCount_ = 0;
        truncatedCount_ = 0;
        errorCount_ = 0;
        rxOff_ = 0;
        rxLen_ = 0;
        return true;
    }

    /// Sends one RTM_GETROUTE or RTM_GETNEIGH dump request for family.
    private bool sendDumpReq(ushort msgType, ubyte family) @trusted
    {
        if (fd_ < 0)
            return false;
        ubyte[NLMSG_HDRLEN + RTMSG_LEN] req;
        immutable uint total = cast(uint)(NLMSG_HDRLEN + RTMSG_LEN);
        req[0] = cast(ubyte)(total & 0xFF);
        req[1] = cast(ubyte)((total >> 8) & 0xFF);
        req[4] = cast(ubyte)(msgType & 0xFF);
        req[5] = cast(ubyte)((msgType >> 8) & 0xFF);
        immutable ushort flags = NLM_F_REQUEST | NLM_F_DUMP;
        req[6] = cast(ubyte)(flags & 0xFF);
        req[7] = cast(ubyte)((flags >> 8) & 0xFF);
        immutable uint s = seq_++;
        if (seq_ == 0)
            seq_ = 1;
        req[8] = cast(ubyte)(s & 0xFF);
        req[9] = cast(ubyte)((s >> 8) & 0xFF);
        req[10] = cast(ubyte)((s >> 16) & 0xFF);
        req[11] = cast(ubyte)((s >> 24) & 0xFF);
        req[NLMSG_HDRLEN] = family;

        immutable ptrdiff_t n = send(fd_, req.ptr, total, 0);
        if (n != cast(ptrdiff_t) total)
            return false;
        activeDumpSeq_ = s;
        return true;
    }

    private bool issueDumpStage(ubyte step) @trusted
    {
        if (step == 1)
            return sendDumpReq(RTM_GETROUTE, AF_INET);
        if (step == 2)
            return sendDumpReq(RTM_GETROUTE, AF_INET6);
        if (step == 3)
            return sendDumpReq(RTM_GETNEIGH, AF_INET);
        if (step == 4)
            return sendDumpReq(RTM_GETNEIGH, AF_INET6);
        return true;
    }

    private void noteResyncNeeded(ulong nowNs) pure
    {
        resyncNeeded_ = true;
        if (dumpStep_ != 0)
        {
            dumpStep_ = 0;
            activeDumpSeq_ = 0;
            dumpRetryPending_ = false;
            dumpStageStartNs_ = 0;
        }
        if (resyncBackoffNs_ == 0)
            resyncBackoffNs_ = NETLINK_RESYNC_MIN_BACKOFF_NS;
        else if (resyncBackoffNs_ >= NETLINK_RESYNC_MAX_BACKOFF_NS / 2)
            resyncBackoffNs_ = NETLINK_RESYNC_MAX_BACKOFF_NS;
        else
            resyncBackoffNs_ *= 2;
        nextResyncAllowedNs_ = nowNs + resyncBackoffNs_;
    }

    private bool requestDumpAt(ulong nowNs) @trusted
    {
        dumpStep_ = 1;
        if (!issueDumpStage(1))
        {
            dumpRetryPending_ = true;
            dumpStageStartNs_ = nowNs;
            nextResyncAllowedNs_ = nowNs + NETLINK_RESYNC_MIN_BACKOFF_NS;
            return false;
        }
        dumpRetryPending_ = false;
        dumpStageStartNs_ = nowNs;
        return true;
    }

    /// Starts a non-blocking dump sequence (routes then neighbors, v4 then v6).
    bool requestDump() @trusted
    {
        return requestDumpAt(monotonicNs());
    }

    private void advanceDumpAt(ulong nowNs) @trusted
    {
        if (dumpStep_ == 0)
            return;
        dumpStep_ += 1;
        if (dumpStep_ > 4)
        {
            dumpStep_ = 0;
            activeDumpSeq_ = 0;
            dumpRetryPending_ = false;
            dumpStageStartNs_ = 0;
            resyncBackoffNs_ = 0;
            nextResyncAllowedNs_ = 0;
            return;
        }
        if (issueDumpStage(dumpStep_))
        {
            dumpRetryPending_ = false;
            dumpStageStartNs_ = nowNs;
        }
        else
        {
            dumpRetryPending_ = true;
            dumpStageStartNs_ = nowNs;
            nextResyncAllowedNs_ = nowNs + NETLINK_RESYNC_MIN_BACKOFF_NS;
        }
    }

    private void checkDumpTimeoutAt(ulong nowNs) pure
    {
        if (dumpStep_ != 0 && dumpStageStartNs_ != 0
                && nowNs >= dumpStageStartNs_ + NETLINK_DUMP_STAGE_TIMEOUT_NS)
        {
            dumpTimeoutCount_ += 1;
            noteResyncNeeded(nowNs);
        }
    }

    /// Reads and parses queued netlink messages without blocking.
    /// Preserves unparsed datagram tails so bursts larger than outEvents
    /// are drained across repeated calls without dropping messages.
    size_t poll(NetlinkEvent[] outEvents) @trusted
    {
        return pollAt(outEvents, monotonicNs());
    }

    private size_t pollAt(NetlinkEvent[] outEvents, ulong nowNs) @trusted
    {
        if (fd_ < 0 || outEvents.length == 0)
            return 0;

        checkDumpTimeoutAt(nowNs);
        if (nowNs >= nextResyncAllowedNs_)
        {
            if (dumpRetryPending_)
            {
                if (issueDumpStage(dumpStep_))
                {
                    dumpRetryPending_ = false;
                    dumpStageStartNs_ = nowNs;
                }
                else
                {
                    nextResyncAllowedNs_ = nowNs + NETLINK_RESYNC_MIN_BACKOFF_NS;
                }
            }
            else if (resyncNeeded_ && dumpStep_ == 0)
            {
                resyncNeeded_ = false;
                requestDumpAt(nowNs);
            }
        }

        size_t total = 0;
        while (total < outEvents.length)
        {
            if (rxOff_ >= rxLen_)
            {
                rxOff_ = 0;
                rxLen_ = 0;
                immutable ptrdiff_t n = recv(fd_, rxBuf_.ptr, rxBuf_.length, MSG_TRUNC);
                if (n < 0)
                {
                    if (errno == EINTR)
                        continue;
                    if (errno == ENOBUFS)
                    {
                        overflowCount_ += 1;
                        noteResyncNeeded(nowNs);
                        continue;
                    }
                    if (errno == EAGAIN || errno == EWOULDBLOCK)
                        break;
                    break;
                }
                if (n == 0)
                    break;
                if (cast(size_t) n > rxBuf_.length)
                {
                    truncatedCount_ += 1;
                    noteResyncNeeded(nowNs);
                    rxLen_ = rxBuf_.length;
                }
                else
                {
                    rxLen_ = cast(size_t) n;
                }
            }

            bool sawDone = false;
            size_t consumed = 0;
            bool sawError = false;
            int errorCode = 0;
            immutable uint expSeq = dumpStep_ != 0 ? activeDumpSeq_ : 0;
            immutable uint expPid = dumpStep_ != 0 ? portId_ : 0;
            total += parseNetlinkMessagesEx(rxBuf_[rxOff_ .. rxLen_], ifindex_,
                    outEvents[total .. $], sawDone, consumed, sawError, errorCode,
                    expSeq, expPid);
            if (sawError)
            {
                errorCount_ += 1;
                if (errorCode == -ENOBUFS)
                    noteResyncNeeded(nowNs);
            }
            rxOff_ += consumed;
            if (rxOff_ >= rxLen_)
            {
                rxOff_ = 0;
                rxLen_ = 0;
            }
            if (sawDone)
                advanceDumpAt(nowNs);
            if (rxOff_ < rxLen_)
                break;
        }
        return total;
    }

    /// Closes the netlink socket. Safe to call when already closed.
    void close() @trusted
    {
        if (fd_ >= 0)
        {
            posixClose(fd_);
            fd_ = -1;
        }
        ifindex_ = 0;
        portId_ = 0;
        activeDumpSeq_ = 0;
        dumpStep_ = 0;
        dumpRetryPending_ = false;
        resyncNeeded_ = false;
        dumpStageStartNs_ = 0;
        nextResyncAllowedNs_ = 0;
        resyncBackoffNs_ = 0;
        dumpTimeoutCount_ = 0;
        rxOff_ = 0;
        rxLen_ = 0;
    }

    /// Returns count of dump-stage timeouts that forced a resync reset.
    ulong dumpTimeoutCount() const pure
    {
        return dumpTimeoutCount_;
    }

    /// Returns count of ENOBUFS receive overflows observed on this socket.
    ulong overflowCount() const pure
    {
        return overflowCount_;
    }

    /// Returns count of truncated netlink datagrams observed with MSG_TRUNC.
    ulong truncatedCount() const pure
    {
        return truncatedCount_;
    }

    /// Returns count of non-zero NLMSG_ERROR frames parsed on this socket.
    ulong errorCount() const pure
    {
        return errorCount_;
    }

    /// Returns the underlying socket descriptor, or -1 if closed.
    int fd() const pure
    {
        return fd_;
    }

    /// Returns the monitored Linux interface index.
    uint ifindex() const pure
    {
        return ifindex_;
    }

    /// Returns true when the netlink socket is open.
    bool isOpen() const pure
    {
        return fd_ >= 0;
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

private void writeU16H(ref ubyte[] b, size_t off, ushort v) pure
{
    b[off] = cast(ubyte)(v & 0xFF);
    b[off + 1] = cast(ubyte)((v >> 8) & 0xFF);
}

private void writeU32H(ref ubyte[] b, size_t off, uint v) pure
{
    b[off] = cast(ubyte)(v & 0xFF);
    b[off + 1] = cast(ubyte)((v >> 8) & 0xFF);
    b[off + 2] = cast(ubyte)((v >> 16) & 0xFF);
    b[off + 3] = cast(ubyte)((v >> 24) & 0xFF);
}

private size_t appendAttr(ref ubyte[] buf, size_t off, ushort type, const(ubyte)[] val) pure
{
    immutable ushort rtaLen = cast(ushort)(RTA_HDRLEN + val.length);
    writeU16H(buf, off, rtaLen);
    writeU16H(buf, off + 2, type);
    buf[off + 4 .. off + 4 + val.length] = val[];
    return off + nlAlign(rtaLen);
}

@("netlink_sync: parse IPv4/IPv6 routes and neighbors with ifindex filter")
unittest
{
    ubyte[512] raw;
    ubyte[] b = raw[];
    size_t pos = 0;

    // 1. RTM_NEWROUTE IPv4 10.200.0.0/24 via 10.93.0.1 oif 7 metric 50 mtu 1400
    {
        size_t start = pos;
        pos += NLMSG_HDRLEN;
        b[pos] = AF_INET;
        b[pos + 1] = 24;
        b[pos + 4] = RT_TABLE_MAIN;
        b[pos + 7] = RTN_UNICAST;
        pos += RTMSG_LEN;
        static immutable ubyte[4] dst = [10, 200, 0, 0];
        static immutable ubyte[4] gw = [10, 93, 0, 1];
        ubyte[4] oif = [7, 0, 0, 0];
        ubyte[4] prio = [50, 0, 0, 0];
        pos = appendAttr(b, pos, RTA_DST, dst[]);
        pos = appendAttr(b, pos, RTA_GATEWAY, gw[]);
        pos = appendAttr(b, pos, RTA_OIF, oif[]);
        pos = appendAttr(b, pos, RTA_PRIORITY, prio[]);
        ubyte[8] metricAttr;
        ubyte[] ma = metricAttr[];
        ubyte[4] mtuVal;
        ubyte[] mv = mtuVal[];
        writeU32H(mv, 0, 1400);
        appendAttr(ma, 0, RTAX_MTU, mv);
        pos = appendAttr(b, pos, RTA_METRICS, ma);
        writeU32H(b, start, cast(uint)(pos - start));
        writeU16H(b, start + 4, RTM_NEWROUTE);
    }

    // 2. RTM_NEWROUTE IPv4 on wrong interface (oif 9) -> filtered out
    {
        size_t start = pos;
        pos += NLMSG_HDRLEN;
        b[pos] = AF_INET;
        b[pos + 1] = 24;
        b[pos + 4] = RT_TABLE_MAIN;
        b[pos + 7] = RTN_UNICAST;
        pos += RTMSG_LEN;
        ubyte[4] oif = [9, 0, 0, 0];
        pos = appendAttr(b, pos, RTA_OIF, oif[]);
        writeU32H(b, start, cast(uint)(pos - start));
        writeU16H(b, start + 4, RTM_NEWROUTE);
    }

    // 3. RTM_NEWNEIGH IPv4 10.93.0.99 lladdr aa:bb:cc:dd:ee:ff REACHABLE oif 7
    {
        size_t start = pos;
        pos += NLMSG_HDRLEN;
        b[pos] = AF_INET;
        writeU32H(b, pos + 4, 7);
        writeU16H(b, pos + 8, NUD_REACHABLE);
        pos += NDMSG_LEN;
        static immutable ubyte[4] ip = [10, 93, 0, 99];
        static immutable ubyte[6] mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        pos = appendAttr(b, pos, NDA_DST, ip[]);
        pos = appendAttr(b, pos, NDA_LLADDR, mac[]);
        writeU32H(b, start, cast(uint)(pos - start));
        writeU16H(b, start + 4, RTM_NEWNEIGH);
    }

    // 4. RTM_NEWNEIGH IPv6 fd00:93::9 lladdr 02:11:22:33:44:55 STALE oif 7
    {
        size_t start = pos;
        pos += NLMSG_HDRLEN;
        b[pos] = AF_INET6;
        writeU32H(b, pos + 4, 7);
        writeU16H(b, pos + 8, NUD_STALE);
        pos += NDMSG_LEN;
        static immutable ubyte[16] ip6 = [0xFD, 0x00, 0x00, 0x93, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        static immutable ubyte[6] mac6 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        pos = appendAttr(b, pos, NDA_DST, ip6[]);
        pos = appendAttr(b, pos, NDA_LLADDR, mac6[]);
        writeU32H(b, start, cast(uint)(pos - start));
        writeU16H(b, start + 4, RTM_NEWNEIGH);
    }

    // 5. RTM_NEWNEIGH IPv4 NUD_FAILED -> neighDel4
    {
        size_t start = pos;
        pos += NLMSG_HDRLEN;
        b[pos] = AF_INET;
        writeU32H(b, pos + 4, 7);
        writeU16H(b, pos + 8, NUD_FAILED);
        pos += NDMSG_LEN;
        static immutable ubyte[4] ip = [10, 93, 0, 99];
        pos = appendAttr(b, pos, NDA_DST, ip[]);
        writeU32H(b, start, cast(uint)(pos - start));
        writeU16H(b, start + 4, RTM_NEWNEIGH);
    }

    NetlinkEvent[8] evs;
    immutable size_t n = parseNetlinkMessages(b[0 .. pos], 7, evs[]);
    assert(n == 4);

    assert(evs[0].kind == NetlinkEventKind.routeAdd4);
    assert(evs[0].prefixLen == 24);
    assert(evs[0].ip4 == [10, 200, 0, 0]);
    assert(evs[0].gw4 == [10, 93, 0, 1]);
    assert(evs[0].metric == 50);
    assert(evs[0].mtu == 1400);

    assert(evs[1].kind == NetlinkEventKind.neighAdd4);
    assert(evs[1].ip4 == [10, 93, 0, 99]);
    assert(evs[1].mac == [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);

    assert(evs[2].kind == NetlinkEventKind.neighAdd6);
    assert(evs[2].ip6[15] == 9);
    assert(evs[2].mac == [0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);

    assert(evs[3].kind == NetlinkEventKind.neighDel4);
    assert(evs[3].ip4 == [10, 93, 0, 99]);

    assert(prefixLenToNetmask4(0) == [0, 0, 0, 0]);
    assert(prefixLenToNetmask4(24) == [255, 255, 255, 0]);
    assert(prefixLenToNetmask4(32) == [255, 255, 255, 255]);
}

@("netlink_sync: NetlinkSyncBus propagates IPv4 and IPv6 routes and neighbors")
@trusted unittest
{
    import netkraft.meta.config : TestLimits;
    import netkraft.net.ipv4.dispatch : Ipv4Config;
    import netkraft.net.ipv6.dispatch : Ipv6Config;

    Ipv4Config cfg4;
    cfg4.localIp = [10, 93, 0, 2];
    cfg4.netmask = [255, 255, 255, 0];
    cfg4.localMac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    Ipv6Config cfg6;
    cfg6.localIp = [0xFD, 0x00, 0x00, 0x93, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    cfg6.prefixLen = 64;
    cfg6.localMac = cfg4.localMac;

    SocketShardT!TestLimits[2] shards;
    assert(shards[0].init(0, 2, cfg4) && shards[1].init(1, 2, cfg4));
    assert(shards[0].initV6(cfg6) && shards[1].initV6(cfg6));

    NetlinkSyncBus bus;
    bus.init(2);

    NetlinkEvent ev;
    ev.kind = NetlinkEventKind.routeAdd4;
    ev.prefixLen = 24;
    ev.ip4 = [10, 200, 0, 0];
    ev.gw4 = [10, 93, 0, 1];
    ev.metric = 10;
    ev.mtu = 1450;
    bus.broadcast(ev);

    NetlinkEvent ev6;
    ev6.kind = NetlinkEventKind.routeAdd6;
    ev6.prefixLen = 64;
    ev6.ip6 = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    ev6.gw6 = [0xFD, 0x00, 0x00, 0x93, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    bus.broadcast(ev6);

    NetlinkEvent nev;
    nev.kind = NetlinkEventKind.neighAdd4;
    nev.ip4 = [10, 93, 0, 55];
    nev.mac = [0x02, 0x55, 0x55, 0x55, 0x55, 0x55];
    nev.hasMac = true;
    bus.broadcast(nev);

    foreach (ushort s; 0 .. 2)
    {
        assert(bus.drainTo(s, shards[s], 100) == 3);
        immutable ubyte[4] dst4 = [10, 200, 0, 42];
        auto r4 = shards[s].stack.routes.lookup(dst4);
        assert(r4.found && !r4.onLink && r4.nextHop == [10, 93, 0, 1] && r4.mtu == 1450);

        immutable ubyte[16] dst6 = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7];
        auto r6 = shards[s].stack6.routes.lookup(dst6);
        assert(r6.found && !r6.onLink && r6.nextHop[15] == 1);

        ubyte[6] mac;
        assert(shards[s].stack.arp.lookup(nev.ip4, 100, mac) && mac == nev.mac);
    }

    // Delete route and neighbor and confirm removal on both shards.
    ev.kind = NetlinkEventKind.routeDel4;
    nev.kind = NetlinkEventKind.neighDel4;
    bus.broadcast(ev);
    bus.broadcast(nev);
    foreach (ushort s; 0 .. 2)
    {
        assert(bus.drainTo(s, shards[s], 200) == 2);
        immutable ubyte[4] dst4 = [10, 200, 0, 42];
        assert(!shards[s].stack.routes.lookup(dst4).found);
        ubyte[6] mac;
        assert(!shards[s].stack.arp.lookup(nev.ip4, 200, mac));
    }
}

@("netlink_sync: NLMSG_ERROR, seq/pid DONE match, and partial datagram drain")
unittest
{
    // 1. NLMSG_ERROR with -ENOBUFS sets sawError, ACK (0) does not.
    ubyte[64] errBuf;
    ubyte[] eb = errBuf[];
    writeU32H(eb, 0, 20);
    writeU16H(eb, 4, NLMSG_ERROR);
    writeU32H(eb, 16, cast(uint)(-ENOBUFS));
    NetlinkEvent[4] evs;
    bool sawDone = false;
    bool sawErr = false;
    size_t consumed = 0;
    int errCode = 0;
    assert(parseNetlinkMessagesEx(eb[0 .. 20], 7, evs[], sawDone, consumed, sawErr, errCode) == 0);
    assert(sawErr && errCode == -ENOBUFS && consumed == 20 && !sawDone);

    writeU32H(eb, 16, 0);
    assert(parseNetlinkMessagesEx(eb[0 .. 20], 7, evs[], sawDone, consumed, sawErr, errCode) == 0);
    assert(!sawErr && errCode == 0 && consumed == 20);

    // 2. NLMSG_DONE matches expectedSeq and expectedPid.
    writeU32H(eb, 0, 20);
    writeU16H(eb, 4, NLMSG_DONE);
    writeU32H(eb, 8, 42);
    writeU32H(eb, 12, 999);
    assert(parseNetlinkMessagesEx(eb[0 .. 20], 7, evs[], sawDone, consumed, sawErr, errCode, 41, 999) == 0);
    assert(!sawDone);
    assert(parseNetlinkMessagesEx(eb[0 .. 20], 7, evs[], sawDone, consumed, sawErr, errCode, 42, 1000) == 0);
    assert(!sawDone);
    assert(parseNetlinkMessagesEx(eb[0 .. 20], 7, evs[], sawDone, consumed, sawErr, errCode, 42, 999) == 0);
    assert(sawDone);

    // 3. Partial datagram continuation recovers all 40 route events across 8-slot batches.
    ubyte[4096] bigBuf;
    ubyte[] bb = bigBuf[];
    size_t pos = 0;
    foreach (i; 0 .. 40)
    {
        size_t start = pos;
        pos += NLMSG_HDRLEN;
        bb[pos] = AF_INET;
        bb[pos + 1] = 32;
        bb[pos + 4] = RT_TABLE_MAIN;
        bb[pos + 7] = RTN_UNICAST;
        pos += RTMSG_LEN;
        ubyte[4] dst = [10, 1, 0, cast(ubyte)(i + 1)];
        ubyte[4] oif = [7, 0, 0, 0];
        pos = appendAttr(bb, pos, RTA_DST, dst[]);
        pos = appendAttr(bb, pos, RTA_OIF, oif[]);
        writeU32H(bb, start, cast(uint)(pos - start));
        writeU16H(bb, start + 4, RTM_NEWROUTE);
    }
    size_t off = 0;
    size_t gotTotal = 0;
    NetlinkEvent[8] batch;
    while (off < pos)
    {
        immutable size_t n = parseNetlinkMessagesEx(bb[off .. pos], 7, batch[],
                sawDone, consumed, sawErr, errCode);
        assert(n > 0 && consumed > 0);
        foreach (k; 0 .. n)
            assert(batch[k].ip4[3] == cast(ubyte)(gotTotal + k + 1));
        gotTotal += n;
        off += consumed;
    }
    assert(gotTotal == 40);
}

@("NetlinkSync: stuck dump timeout and ENOBUFS backoff recovery")
unittest
{
    NetlinkSync nl;

    // 1. Stuck dump stage resets after timeout, increments counter, and arms resync.
    nl.dumpStep_ = 2;
    nl.activeDumpSeq_ = 77;
    nl.dumpStageStartNs_ = 1_000_000_000UL;
    nl.checkDumpTimeoutAt(1_000_000_000UL + NETLINK_DUMP_STAGE_TIMEOUT_NS - 1);
    assert(nl.dumpStep_ == 2);
    assert(nl.dumpTimeoutCount() == 0);
    nl.checkDumpTimeoutAt(1_000_000_000UL + NETLINK_DUMP_STAGE_TIMEOUT_NS);
    assert(nl.dumpStep_ == 0);
    assert(nl.activeDumpSeq_ == 0);
    assert(nl.resyncNeeded_);
    assert(nl.dumpTimeoutCount() == 1);
    assert(nl.resyncBackoffNs_ == NETLINK_RESYNC_MIN_BACKOFF_NS);
    assert(nl.nextResyncAllowedNs_ == 1_000_000_000UL + NETLINK_DUMP_STAGE_TIMEOUT_NS
            + NETLINK_RESYNC_MIN_BACKOFF_NS);

    // 2. Repeated ENOBUFS aborts in-flight dump and doubles backoff up to max cap.
    nl.dumpStep_ = 3;
    nl.activeDumpSeq_ = 88;
    nl.dumpStageStartNs_ = 5_000_000_000UL;
    nl.noteResyncNeeded(5_000_000_000UL);
    assert(nl.dumpStep_ == 0);
    assert(nl.resyncNeeded_);
    assert(nl.resyncBackoffNs_ == NETLINK_RESYNC_MIN_BACKOFF_NS * 2);
    assert(nl.nextResyncAllowedNs_ == 5_000_000_000UL + NETLINK_RESYNC_MIN_BACKOFF_NS * 2);

    foreach (_; 0 .. 10)
        nl.noteResyncNeeded(10_000_000_000UL);
    assert(nl.resyncBackoffNs_ == NETLINK_RESYNC_MAX_BACKOFF_NS);
    assert(nl.nextResyncAllowedNs_ == 10_000_000_000UL + NETLINK_RESYNC_MAX_BACKOFF_NS);

    // 3. Completing stage 4 resets backoff state.
    nl.dumpStep_ = 4;
    nl.advanceDumpAt(20_000_000_000UL);
    assert(nl.dumpStep_ == 0);
    assert(nl.resyncBackoffNs_ == 0);
    assert(nl.nextResyncAllowedNs_ == 0);

    // 4. Stuck dumpRetryPending_ stage also times out and resets dumpStep_.
    nl.dumpStep_ = 2;
    nl.dumpRetryPending_ = true;
    nl.dumpStageStartNs_ = 30_000_000_000UL;
    nl.checkDumpTimeoutAt(30_000_000_000UL + NETLINK_DUMP_STAGE_TIMEOUT_NS - 1);
    assert(nl.dumpStep_ == 2);
    assert(nl.dumpTimeoutCount() == 1);
    nl.checkDumpTimeoutAt(30_000_000_000UL + NETLINK_DUMP_STAGE_TIMEOUT_NS);
    assert(nl.dumpStep_ == 0);
    assert(!nl.dumpRetryPending_);
    assert(nl.resyncNeeded_);
    assert(nl.dumpTimeoutCount() == 2);
}
